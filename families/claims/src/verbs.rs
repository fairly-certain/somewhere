//! `claims.assert.v1` and `claims.retract.v1` verbs (edges.md, "The capabilities").

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_claims::{Cardinality, ClaimInput, ClaimObject, ClaimTypeRegistry, Subject, object_key};
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::failure::Failure;

/// Input to `claims.assert.v1`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct AssertInput {
    pub subject: String,
    #[serde(rename = "type")]
    pub claim_type: String,
    pub object: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
}

/// Output of `claims.assert.v1`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct AssertOutput {
    pub subject: String,
    #[serde(rename = "type")]
    pub claim_type: String,
    pub claims: Vec<Value>,
}

/// `claims.assert.v1`: records a principal's claim in the `claims` View.
#[derive(Debug, Clone)]
pub(crate) struct Assert {
    pub registry: ClaimTypeRegistry,
}

impl Verb for Assert {
    const NAME: &'static str = "claims.assert.v1";
    type Input = AssertInput;
    type Output = AssertOutput;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Assert a principal claim on a subject in the claims View.",
            "Link a branch to a ticket, set a label, or record focus.",
        )
        .avoid_when("Avoid for observer facts.")
        .prerequisite("registered claim type", None)
        .arguments(&[
            ("subject", "Subject ID."),
            ("type", "Claim type."),
            ("object", "Tagged ClaimObject."),
            ("resource_generation", "Generation."),
            ("evidence", "Evidence."),
            ("note", "Short note."),
            ("arguments", "Condition arguments."),
        ])
        .example(json!({"subject": "res_1", "type": "label", "object": {"kind": "value", "value": "Work"}}))
        .cli(CliHint {
            path: Some(vec!["link".into()]),
            positional: vec!["subject".into(), "type".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: AssertInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<AssertOutput>, Failure> {
        let subject = Subject::new(input.subject)?;
        let object: ClaimObject = serde_json::from_value(input.object)
            .map_err(|e| Failure::Invalid(format!("object is not a valid ClaimObject: {e}")))?;
        let claim_input = ClaimInput {
            subject: subject.clone(),
            claim_type: input.claim_type.clone(),
            object: object.clone(),
            resource_generation: input.resource_generation,
            evidence: input.evidence,
            note: input.note,
            arguments: input.arguments,
        };
        let ty = self.registry.validate_claim(&claim_input)?;
        let obj_key = object_key(&object).map_err(|e| Failure::Invalid(e.to_string()))?;
        let stale_at = ty.stale.stale_after_seconds().and_then(|secs| {
            let secs_i64 = i64::try_from(secs).ok()?;
            call.accepted
                .checked_add(SignedDuration::from_secs(secs_i64))
                .ok()
        });
        // Writer and canonical key are stamped by the kernel from record.principal.
        let mut row = json!({
            "subject": subject.as_str(),
            "resource": subject.resource(),
            "type": ty.name,
            "cardinality": ty.cardinality,
            "object": object,
            "object_key": obj_key,
            "observed_at": call.accepted,
            "derived": ty.derived,
        });
        if let Some(obj) = row.as_object_mut() {
            if let Some(g) = claim_input.resource_generation {
                obj.insert("resource_generation".into(), json!(g));
            }
            if let Some(s) = stale_at {
                obj.insert("stale_at".into(), json!(s));
            }
            if let Some(ev) = claim_input.evidence {
                obj.insert("evidence".into(), ev);
            }
            if let Some(note) = claim_input.note {
                obj.insert("note".into(), json!(note));
            }
            if let Some(args) = claim_input.arguments {
                obj.insert("arguments".into(), args);
            }
        }
        let summary = format!("Asserted {} on {}", ty.name, subject);
        let native = json!({"subject": subject.as_str(), "type": ty.name});
        Ok(Ran::new(
            AssertOutput {
                subject: subject.into(),
                claim_type: ty.name,
                claims: vec![row],
            },
            native,
            summary,
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct RetractInput {
    pub subject: String,
    #[serde(rename = "type")]
    pub claim_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Output of `claims.retract.v1`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct RetractOutput {
    pub subject: String,
    #[serde(rename = "type")]
    pub claim_type: String,
    pub retracted: bool,
    pub claims: Vec<Value>,
}

/// `claims.retract.v1`: ends a principal's own claim in the `claims` View.
#[derive(Debug, Clone)]
pub(crate) struct Retract {
    pub registry: ClaimTypeRegistry,
}

impl Verb for Retract {
    const NAME: &'static str = "claims.retract.v1";
    type Input = RetractInput;
    type Output = RetractOutput;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Retract a principal's own claim in the claims View.",
            "End a link, label, or focus owned by the caller.",
        )
        .avoid_when("Avoid for observer claims.")
        .prerequisite("registered claim type", None)
        .arguments(&[
            ("subject", "Subject ID."),
            ("type", "Claim type."),
            ("object", "ClaimObject (many-valued)."),
            ("note", "Short note."),
        ])
        .example(json!({"subject": "res_1", "type": "label"}))
        .cli(CliHint {
            path: Some(vec!["unlink".into()]),
            positional: vec!["subject".into(), "type".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: RetractInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<RetractOutput>, Failure> {
        let subject = Subject::new(input.subject)?;
        let ty = self.registry.get_type(&input.claim_type).ok_or_else(|| {
            Failure::UnknownType(format!(
                "claim type {:?} is not registered",
                input.claim_type
            ))
        })?;
        let object = match (ty.cardinality, input.object) {
            (_, Some(raw)) => serde_json::from_value::<ClaimObject>(raw)
                .map_err(|e| Failure::Invalid(format!("object is not a valid ClaimObject: {e}")))?,
            (Cardinality::One, None) => ClaimObject::value(Value::Null),
            (Cardinality::Many, None) => {
                return Err(Failure::Invalid(format!(
                    "retracting many-valued claim type {:?} requires object",
                    ty.name
                )));
            }
        };
        let obj_key = object_key(&object).map_err(|e| Failure::Invalid(e.to_string()))?;
        let mut row = json!({
            "subject": subject.as_str(),
            "resource": subject.resource(),
            "type": ty.name,
            "cardinality": ty.cardinality,
            "object": object,
            "object_key": obj_key,
            "observed_at": call.accepted,
            "ended_at": call.accepted,
            "derived": ty.derived,
        });
        if let Some(note) = input.note
            && let Some(obj) = row.as_object_mut()
        {
            obj.insert("note".into(), json!(note));
        }
        let summary = format!("Retracted {} on {}", ty.name, subject);
        let native = json!({"subject": subject.as_str(), "type": ty.name, "retracted": true});
        Ok(Ran::new(
            RetractOutput {
                subject: subject.into(),
                claim_type: ty.name,
                retracted: true,
                claims: vec![row],
            },
            native,
            summary,
        ))
    }
}
