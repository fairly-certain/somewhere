//! S7's vocabulary (rust-r2.md, commit 22): the fake `docs.read.v1` and `docs.summarise.v1`,
//! whose results are protected content, the `read_evidence` step, the `note` step and the
//! `decision` expectation.
//!
//! The readings picked where the file is open:
//!
//! - Both capabilities are repeatable reads that keep their result as evidence and declare
//!   it secret, so every read of what they retained is an `information.transfer` Decision
//!   with the fact `content_class: secret`, recorded on the Operation that retained it.
//! - `read_evidence` reads the Operation's first artifact through the `evidence` View as
//!   the principal. A `destination` names where the reader sends the content, a model in
//!   S7's other session; without one it is the reader's own.
//! - `decision` reads the newest Decision recorded on the Operation the step read: its
//!   outcome, a statement that matched with that outcome, and `fresh`, that the step
//!   recorded it.
//! - `note` delivers `kernel.operation.note.v1` against the notes the Operation has.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_kernel::evidence::{
    CachePolicy, CacheValidity, DeliveryRecall, DerivedFrom, SourceRevocation,
};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    IntentKey, OperationIntent, Principal, Receipt, SchemaDoc, ViewRequest, reason,
};

use crate::load::Span;
use crate::world::{World, WorldError, action};

// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const READ: &str = "docs.read.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the scenario world's own fake capability, which no registry row gives
pub const SUMMARISE: &str = "docs.summarise.v1";

const INPUT: &str = r#"{"type":"object","required":["document"],"additionalProperties":false,"properties":{"document":{"type":"string"}}}"#;
const OUTPUT: &str = r#"{"type":"object"}"#;

/// `read_evidence`: a read of what the Operation under `key` retained.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadEvidenceSpec {
    pub key: String,
    pub principal: String,
    pub destination: Option<String>,
    #[serde(default)]
    pub cached: bool,
}

/// `revoke_source`: revokes `principal`'s access to `(instance, object)` at the source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeSourceSpec {
    pub principal: String,
    pub instance: String,
    pub object: String,
    #[serde(default)]
    pub reason: String,
}

/// `cache_validity`: declares an access-validity window for cached reads of `key`'s artifact.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheValiditySpec {
    pub key: String,
    pub principal: String,
    pub lasts: Span,
}

/// `delivered`: checks pre-revocation deliveries recorded for `key`'s artifact.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveredExpect {
    pub key: String,
    pub principal: String,
    pub min_count: usize,
    pub recallable: bool,
}

/// `note`: a note on the Operation under `key`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteSpec {
    pub key: String,
    pub principal: String,
    pub text: String,
}

/// The `decision` expectation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionExpect {
    pub outcome: DecisionOutcome,
    pub statement: Option<String>,
    #[serde(default)]
    pub fresh: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Allow,
    Ask,
    Deny,
}

impl DecisionOutcome {
    fn as_str(self) -> &'static str {
        match self {
            DecisionOutcome::Allow => "allow",
            DecisionOutcome::Ask => "ask",
            DecisionOutcome::Deny => "deny",
        }
    }
}

/// A document read or summary: the fake's text for the document named.
#[derive(Debug)]
struct Document {
    provider: String,
    summary: bool,
}

impl Execute for Document {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let document = call.arguments["document"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let (text, summary) = if self.summary {
            (
                format!("Summary of {document}: revenue rose; costs held."),
                format!("Summarised {document}."),
            )
        } else {
            (
                format!("{document}: the protected quarterly figures."),
                format!("Read {document}."),
            )
        };
        let mut output = Map::new();
        output.insert("document".into(), json!(document));
        output.insert("text".into(), json!(text));
        if let Ok(access) = sw_digest::digest::<sw_digest::Payload>(
            &json!({"instance": self.provider, "object": document}).to_string(),
        ) {
            let lineage = DerivedFrom {
                instance: self.provider.clone(),
                object: document.clone(),
                access,
            };
            if let Ok(val) = serde_json::to_value(lineage) {
                output.insert("derived_from".into(), val);
            }
        }
        let receipt = Receipt {
            provider: self.provider.clone(),
            native: json!({"document": document}),
            output,
            summary,
            resource_generation: None,
        };
        Box::pin(async move { Ok(receipt) })
    }
}

/// S7's capabilities over the fake's provider name, or none for another name.
pub fn capability(name: &str, provider: &str) -> Result<Option<CapabilityDecl>, EffectError> {
    let summary = match name {
        READ => false,
        SUMMARISE => true,
        _ => return Ok(None),
    };
    let failed = |e: String| EffectError::new(Code::Failed, reason::SW_EFFECT_FAILED, e);
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(name).map_err(|e| failed(e.to_string()))?,
        SchemaDoc::parse(INPUT).map_err(|e| failed(e.to_string()))?,
        SchemaDoc::parse(OUTPUT).map_err(|e| failed(e.to_string()))?,
        Effect::RepeatableRead(Arc::new(Document {
            provider: provider.to_owned(),
            summary,
        })),
        provider,
    );
    decl.evidence = true;
    decl.secret = true;
    decl.describe.summary = if summary {
        "Summarise a protected document.".into()
    } else {
        "Read a protected document.".into()
    };
    Ok(Some(decl))
}

impl World {
    /// `read_evidence`: the read of the Operation's first artifact, decided and recorded as
    /// its Decision; a refusal is the step's.
    pub(crate) fn read_evidence(&mut self, spec: &ReadEvidenceSpec) -> Result<(), WorldError> {
        let (index, record) = self.one(&spec.key)?;
        let reference = record
            .result
            .as_ref()
            .and_then(|r| r.artifacts.first())
            .map(|a| a.reference)
            .ok_or_else(|| action(format!("{} retained nothing", spec.key)))?;
        let principal: Principal = spec
            .principal
            .parse()
            .map_err(|e| action(format!("principal {}: {e}", spec.principal)))?;
        let mut arguments = std::collections::BTreeMap::new();
        arguments.insert("ref".to_owned(), reference.to_string());
        if let Some(destination) = &spec.destination {
            arguments.insert("destination".to_owned(), destination.clone());
        }
        if spec.cached {
            arguments.insert("cached".to_owned(), "true".to_owned());
        }
        let before = self.decided(index, record.id);
        self.read_from = Some((index, record.id, before));
        let request = ViewRequest {
            view: sw_kernel::evidence::VIEW.into(),
            principal: Some(principal),
            arguments,
            ..ViewRequest::default()
        };
        let read = self.call(index, |k, now| Ok(k.read(request, now).map(|_| ())))?;
        if let Some(Err(refusal)) = read {
            self.refusals.push(refusal);
        }
        Ok(())
    }

    /// `revoke_source`: records upstream source revocation on every running daemon.
    pub(crate) fn revoke_source(&mut self, spec: &RevokeSourceSpec) -> Result<(), WorldError> {
        let principal: Principal = spec
            .principal
            .parse()
            .map_err(|e| action(format!("principal {}: {e}", spec.principal)))?;
        let reason = if spec.reason.is_empty() {
            "revoked at upstream source".to_owned()
        } else {
            spec.reason.clone()
        };
        for index in 0..self.nodes.len() {
            let principal = principal.clone();
            let instance = spec.instance.clone();
            let object = spec.object.clone();
            let reason = reason.clone();
            let _ = self.call(index, |k, now| {
                k.revoke_source_access(SourceRevocation {
                    principal,
                    instance,
                    object,
                    revoked_at: now,
                    reason,
                })
            })?;
        }
        Ok(())
    }

    /// `cache_validity`: declares an access-validity window for cached reads of `key`'s artifact.
    pub(crate) fn cache_validity(&mut self, spec: &CacheValiditySpec) -> Result<(), WorldError> {
        let (index, record) = self.one(&spec.key)?;
        let reference = record
            .result
            .as_ref()
            .and_then(|r| r.artifacts.first())
            .map(|a| a.reference)
            .ok_or_else(|| action(format!("{} retained nothing", spec.key)))?;
        let principal: Principal = spec
            .principal
            .parse()
            .map_err(|e| action(format!("principal {}: {e}", spec.principal)))?;
        let lasts = spec.lasts.0;
        let _ = self.call(index, |k, now| {
            let valid_until = now.checked_add(lasts).map_err(|e| {
                sw_kernel::KernelError::Corrupt(format!("cache_validity lasts: {e}"))
            })?;
            k.set_cache_validity(CacheValidity {
                reference,
                principal,
                valid_until,
                policy: CachePolicy::OfflineAllowed,
            })
        })?;
        Ok(())
    }

    /// `delivered`: checks that pre-revocation deliveries are reported honestly as outside recall.
    pub(crate) fn expect_delivered(&self, want: &DeliveredExpect) -> Result<(), String> {
        let (index, record) = self.one(&want.key).map_err(|e| e.to_string())?;
        let reference = record
            .result
            .as_ref()
            .and_then(|r| r.artifacts.first())
            .map(|a| a.reference)
            .ok_or_else(|| format!("{} retained nothing", want.key))?;
        let principal: Principal = want
            .principal
            .parse()
            .map_err(|e| format!("principal {}: {e}", want.principal))?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or("the daemon is down")?;
        let deliveries = kernel
            .delivered_evidence(reference)
            .map_err(|e| e.to_string())?;
        let matching: Vec<_> = deliveries
            .into_iter()
            .filter(|d| d.principal == principal)
            .collect();
        if matching.len() < want.min_count {
            return Err(format!(
                "{} has {} deliveries for {}, want at least {}",
                want.key,
                matching.len(),
                want.principal,
                want.min_count
            ));
        }
        if matching.iter().any(|d| {
            let is_recallable = !matches!(d.recall, DeliveryRecall::OutsideRecall);
            is_recallable != want.recallable
        }) {
            return Err(format!(
                "{} reported recallable != {} for {}",
                want.key, want.recallable, want.principal
            ));
        }
        Ok(())
    }

    /// Executes S7's document/revocation/cache-validity/note steps in one call from `run.rs`.
    pub(crate) fn run_document_steps(
        &mut self,
        step: &crate::load::Step,
    ) -> Result<(), WorldError> {
        use crate::install::typed;
        if let Some(spec) = step
            .read_evidence
            .as_ref()
            .and_then(typed::<ReadEvidenceSpec>)
        {
            self.read_evidence(&spec)?;
        }
        if let Some(spec) = step
            .revoke_source
            .as_ref()
            .and_then(typed::<RevokeSourceSpec>)
        {
            self.revoke_source(&spec)?;
        }
        if let Some(spec) = step
            .cache_validity
            .as_ref()
            .and_then(typed::<CacheValiditySpec>)
        {
            self.cache_validity(&spec)?;
        }
        if let Some(spec) = step.note.as_ref().and_then(typed::<NoteSpec>) {
            self.note(&spec)?;
        }
        Ok(())
    }

    /// Checks S7's `decision` and `delivered` expectations in one call from `run.rs`.
    pub(crate) fn expect_documents(&self, expect: &crate::load::Expect, failed: &mut Vec<String>) {
        use crate::install::typed;
        if let Some(w) = expect.decision.as_ref().and_then(typed::<DecisionExpect>)
            && let Err(problem) = self.expect_decision(&w)
        {
            failed.push(format!("decision: {problem}"));
        }
        if let Some(w) = expect.delivered.as_ref().and_then(typed::<DeliveredExpect>)
            && let Err(problem) = self.expect_delivered(&w)
        {
            failed.push(format!("delivered: {problem}"));
        }
    }

    /// `note`: the note delivered against the notes the Operation has.
    pub(crate) fn note(&mut self, spec: &NoteSpec) -> Result<(), WorldError> {
        let (index, record) = self.one(&spec.key)?;
        let by: Principal = spec
            .principal
            .parse()
            .map_err(|e| action(format!("principal {}: {e}", spec.principal)))?;
        let intent = OperationIntent::Note {
            key: IntentKey::new(format!("note-{}-{}", spec.key, record.notes))
                .map_err(|e| action(e.to_string()))?,
            text: spec.text.clone(),
            revision: record.notes,
        };
        match self.deliver(index, record.id, intent, &by)? {
            Some(Ok(_)) => self.answered = Some(crate::load::IntentOutcome::New),
            Some(Err(refusal)) => self.refusals.push(refusal),
            None => {}
        }
        self.run()
    }

    /// How many Decisions daemon `index` recorded on `operation`.
    fn decided(&self, index: usize, operation: sw_kernel::OperationId) -> usize {
        self.nodes[index]
            .kernel
            .as_ref()
            .and_then(|k| k.decisions(operation).ok())
            .map_or(0, |d| d.len())
    }

    /// `decision`: the newest Decision on the Operation the step read.
    pub(crate) fn expect_decision(&self, want: &DecisionExpect) -> Result<(), String> {
        let (index, operation, before) = self
            .read_from
            .ok_or("the decision expectation follows a read_evidence step")?;
        let kernel = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or("the daemon is down")?;
        let decisions = kernel.decisions(operation).map_err(|e| e.to_string())?;
        let newest = decisions.last().ok_or("no Decision is recorded")?;
        let trace = kernel
            .decision_trace(*newest)
            .map_err(|e| e.to_string())?
            .ok_or("the newest Decision has no trace")?;
        let mut problems = Vec::new();
        let outcome = trace["outcome"].as_str().unwrap_or_default();
        if outcome != want.outcome.as_str() {
            problems.push(format!(
                "the Decision is {outcome}, want {}",
                want.outcome.as_str()
            ));
        }
        if want.fresh == Some(true) && decisions.len() <= before {
            problems.push("the read recorded no Decision of its own".into());
        }
        if want.fresh == Some(false) && decisions.len() > before {
            problems.push("the cached read recorded a new Decision when cache was valid".into());
        }
        if let Some(statement) = &want.statement
            && !matched(&trace, statement, want.outcome.as_str())
        {
            problems.push(format!("{statement} did not decide it: {trace}"));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}

/// Reports any S7 document step fields on `step` that failed to parse into their typed spec.
pub(crate) fn step_unexecuted(step: &crate::load::Step) -> Vec<&'static str> {
    use crate::install::typed;
    [
        (
            "cache_validity",
            step.cache_validity
                .as_ref()
                .is_some_and(|v| typed::<CacheValiditySpec>(v).is_none()),
        ),
        (
            "note",
            step.note
                .as_ref()
                .is_some_and(|v| typed::<NoteSpec>(v).is_none()),
        ),
        (
            "read_evidence",
            step.read_evidence
                .as_ref()
                .is_some_and(|v| typed::<ReadEvidenceSpec>(v).is_none()),
        ),
        (
            "revoke_source",
            step.revoke_source
                .as_ref()
                .is_some_and(|v| typed::<RevokeSourceSpec>(v).is_none()),
        ),
    ]
    .into_iter()
    .filter_map(|(name, bad)| bad.then_some(name))
    .collect()
}

/// Reports any S7 document expectation fields on `expect` that failed to parse.
pub(crate) fn expect_unexecuted(expect: &crate::load::Expect) -> Vec<&'static str> {
    use crate::install::typed;
    [
        (
            "decision",
            expect
                .decision
                .as_ref()
                .is_some_and(|v| typed::<DecisionExpect>(v).is_none()),
        ),
        (
            "delivered",
            expect
                .delivered
                .as_ref()
                .is_some_and(|v| typed::<DeliveredExpect>(v).is_none()),
        ),
    ]
    .into_iter()
    .filter_map(|(name, bad)| bad.then_some(name))
    .collect()
}

/// Whether a statement named `id` matched in the trace with `effect`.
fn matched(value: &Value, id: &str, effect: &str) -> bool {
    match value {
        Value::Object(members) => {
            (members.get("id").and_then(Value::as_str) == Some(id)
                && members.get("effect").and_then(Value::as_str) == Some(effect))
                || members.values().any(|v| matched(v, id, effect))
        }
        Value::Array(items) => items.iter().any(|v| matched(v, id, effect)),
        _ => false,
    }
}
