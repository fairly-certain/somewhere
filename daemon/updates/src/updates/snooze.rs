//! `updates.decision.snooze.v1`: snoozes a cross-device decision or convergence prompt
//! by folding a `snooze:<operation>` row into the `updates` View so every enrolled peer sees
//! the snooze state without duplicate notifications.

use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_kernel::describe::{Describe, Prerequisite};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Receipt, SchemaDoc,
};

use super::{Verb, reason};
use crate::UpdatesError;

const DEFAULT_SNOOZE_SECONDS: i64 = 3600;
const MAX_SNOOZE_SECONDS: i64 = 7 * 86_400;

pub(crate) const INPUT_SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"required":["operation"],"properties":{"operation":{"type":"string","minLength":4,"maxLength":128},"reason":{"type":"string","maxLength":512},"duration_seconds":{"type":"integer","minimum":1,"maximum":604800},"until":{"type":"string"}}}"#;
pub(crate) const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"key":{"type":"string"},"operation":{"type":"string"},"until":{"type":"string"},"snoozed_at":{"type":"string"},"reason":{"type":"string"},"rows":{"type":"array"}}}"#;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DecisionSnoozeInput {
    pub operation: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub duration_seconds: Option<u64>,
    #[serde(default)]
    pub until: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DecisionSnoozeOutput {
    pub key: String,
    pub operation: String,
    pub until: Timestamp,
    pub snoozed_at: Timestamp,
    pub reason: String,
    pub rows: Vec<Value>,
}

pub(crate) struct DecisionSnooze {
    pub(crate) clock: Arc<dyn Clock>,
}

impl Verb for DecisionSnooze {
    const NAME: &'static str = "updates.decision.snooze.v1";
}

impl DecisionSnooze {
    fn execute_sync(&self, raw: &Value, principal: &str) -> Result<Receipt, EffectError> {
        let input: DecisionSnoozeInput = serde_json::from_value(raw.clone()).map_err(|e| {
            EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                format!("invalid {} arguments: {e}", Self::NAME),
            )
        })?;
        let op = input.operation.trim().to_owned();
        if op.is_empty() || !op.starts_with("op_") {
            return Err(EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                format!("updates.decision.snooze.v1 expects an op_... operation ID, got {op:?}"),
            ));
        }
        let now = self.clock.now();
        let until = match input.until {
            Some(ts) => ts,
            None => {
                let secs = input
                    .duration_seconds
                    .and_then(|s| i64::try_from(s).ok())
                    .unwrap_or(DEFAULT_SNOOZE_SECONDS)
                    .clamp(1, MAX_SNOOZE_SECONDS);
                now + SignedDuration::from_secs(secs)
            }
        };
        let reason_text = input
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("snoozed by operator")
            .to_owned();
        let key = format!("snooze:{op}");
        let row = json!({
            "key": key,
            "kind": "snooze",
            "operation": op,
            "until": until,
            "snoozed_at": now,
            "snoozed_by": principal,
            "reason": reason_text,
        });
        let output_val = DecisionSnoozeOutput {
            key,
            operation: op.clone(),
            until,
            snoozed_at: now,
            reason: reason_text.clone(),
            rows: vec![row],
        };
        let Value::Object(output) = serde_json::to_value(output_val).unwrap_or_default() else {
            return Err(EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                "failed to serialize snooze output",
            ));
        };
        let summary = format!("Snoozed decision {op} until {until}: {reason_text}.");
        Ok(Receipt {
            provider: sw_core::DAEMON_PROVIDER.into(),
            native: json!({"operation": op, "until": until}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

impl Execute for DecisionSnooze {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let who = call.daemon.id.to_string();
            self.execute_sync(call.arguments, &who)
        })
    }
}

fn describe() -> Describe {
    Describe {
        summary: "Snooze a pending cross-device decision across the fleet by recording a snooze:<operation> row in the updates View.".into(),
        use_when: Some(
            "Never directly: invoked when an operator snoozes a decision in the Somewhere Web UI or client; read sw://views/updates.".into(),
        ),
        avoid_when: Some("The decision has already been approved, denied, or settled.".into()),
        prerequisites: vec![Prerequisite {
            name: "the decisions View lists the pending operation ID".into(),
            detail: Some("Read sw://views/decisions to obtain the pending operation ID.".into()),
        }],
        example: Some(json!({
            "operation": "op_01JBQ6F1A3C5E7G9J173N5P7R9",
            "duration_seconds": 3600,
            "reason": "snoozed until after build"
        })),
        arguments: sw_kernel::describe::arguments(&[
            ("operation", "Operation ID (op_...) of the decision to snooze."),
            ("reason", "Optional note explaining why the decision was snoozed."),
            ("duration_seconds", "Snooze duration in seconds (default 3600, max 604800)."),
            ("until", "Optional explicit RFC3339 timestamp when the snooze expires."),
        ]),
        cli: None,
    }
}

pub(crate) fn capability_name() -> Result<CapabilityName, UpdatesError> {
    CapabilityName::new(DecisionSnooze::NAME)
        .map_err(|e| UpdatesError::Failed(format!("updates.decision.snooze.v1: {e}")))
}

pub(super) fn register(
    composer: &mut sw_core::Composer,
    clock: Arc<dyn Clock>,
) -> Result<CapabilityName, UpdatesError> {
    let bad = |e: &dyn std::fmt::Display| {
        UpdatesError::Failed(format!("updates.decision.snooze.v1: {e}"))
    };
    let name = capability_name()?;
    let mut decl = CapabilityDecl::new(
        name.clone(),
        SchemaDoc::parse(INPUT_SCHEMA).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT_SCHEMA).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(DecisionSnooze { clock })),
        sw_core::DAEMON_PROVIDER,
    );
    decl.timeout = SignedDuration::from_secs(10);
    decl.describe = describe();
    decl.publishes = vec![super::VIEW.into(), "operation".into()];
    composer.daemon_capability(decl);
    Ok(name)
}
