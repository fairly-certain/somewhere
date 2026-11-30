//! Saved approvals on file (kernel.md, Decision; rust-r2.md, "The kernel pieces R1 left
//! unbuilt"). An `always` reply to an ask saves the pattern the ask offered. The kernel
//! adds it to the policy the next Decision reads at once, and submits
//! `kernel.approval.save.v1` for the person who replied, in the same transaction as the
//! reply: an Operation of its own, with its own Decision and journal, whose handler adds
//! the pattern to the daemon's saved approvals through the [`ApprovalStore`] the
//! composition root gives it. `forged`'s store is `saved-approvals.yaml` beside
//! `forge.yaml`, so the approval outlives the process: a crash before the handler ran is
//! recovered like any idempotent write, and the next start reads the file.
//!
//! The kernel decides the save with its own statement, `policy/approvals.yaml`, read before
//! the policy's layers, with one fact: that the person answered `always` to an ask
//! addressed to them. A client cannot submit the save itself.

use std::sync::Arc;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_store::{Full, Txn};

use crate::effect::{Effect, EffectCall, EffectFuture, Execute, Receipt};
use crate::error::{Code, EffectError, KernelError, Refusal};
use crate::id::OperationId;
use crate::intent::Intent;
use crate::interaction::{Checked, Interacted, InteractionReply};
use crate::kernel::{Abort, Core};
use crate::pipeline::{self, Admission};
use crate::policy::{Layer, SavedPattern};
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::reason;
use crate::registry::{CapabilityDecl, RegistryError, SchemaDoc};

/// The capability an `always` reply submits.
pub const APPROVAL_SAVE: &str = "kernel.approval.save.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): the kernel's own name; forge-names is generated from the kernel, so the kernel takes no constant from it

/// The save's input, as Go's `kernel.KernelSchema` writes it.
const INPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"sw:kernel.approval.save.v1/in","capability":"kernel.approval.save.v1","type":"object","properties":{"operation":{"type":"string","minLength":1},"answer":{"type":"string","minLength":1},"pattern":{"type":"object","required":["action","principal","scope"],"properties":{"action":{"type":"string","minLength":1},"context":{"type":"string","minLength":1},"principal":{"type":"string","minLength":1},"resources":{"type":"array","items":{"type":"string"}},"scope":{"type":"string","enum":["user","workspace"]}}}},"required":["operation","answer","pattern"]}"#;

/// The save's result: the pattern it saved and where.
const OUTPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"sw:kernel.approval.save.v1/out","capability":"kernel.approval.save.v1","type":"object","properties":{"pattern":{"type":"object"},"source":{"type":"string"},"operation":{"type":"string"},"answer":{"type":"string"}},"required":["pattern","source","operation","answer"]}"#;

/// The kernel's statement that decides a save.
const STATEMENTS: &str = include_str!("../policy/approvals.yaml");

/// The kernel's statement about saves as a layer.
pub(crate) fn layer() -> Result<Layer, KernelError> {
    Layer::parse("kernel:approvals", STATEMENTS).map_err(|e| KernelError::Corrupt(e.to_string()))
}

/// What a store did with a pattern: where it keeps it, and whether it was new.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub source: String,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): what one save did, read once by its caller
    pub added: bool,
}

/// Where the daemon keeps its saved approvals. `save` adds the pattern unless the
/// approvals hold it already, so a retry after a process loss saves it once.
pub trait ApprovalStore: Send + Sync + std::fmt::Debug + 'static {
    fn save<'a>(
        &'a self,
        pattern: &'a SavedPattern,
    ) -> EffectFuture<'a, Result<Stored, EffectError>>;
}

/// A save's arguments: the Operation whose ask was answered, the answer's key and the
/// pattern the ask offered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Arguments {
    pub(crate) operation: OperationId,
    pub(crate) answer: String,
    pub(crate) pattern: SavedPattern,
}

/// The save's handler over a store.
struct Handler {
    store: Arc<dyn ApprovalStore>,
}

impl Execute for Handler {
    /// The save runs only through [`Execute::interact`]: it writes the daemon's own file,
    /// not a provider's state, so its result carries no receipt.
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "the kernel runs a save through interact".into(),
                chain: Vec::new(),
                retryable: false,
            })
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        _latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        Box::pin(async move {
            let arguments: Arguments =
                serde_json::from_value(call.arguments.clone()).map_err(|e| EffectError {
                    code: Code::Failed,
                    reason: reason::SW_INTENT_ARGUMENTS,
                    message: format!("a save names the Operation, the answer and the pattern: {e}"),
                    chain: Vec::new(),
                    retryable: false,
                })?;
            let stored = self.store.save(&arguments.pattern).await?;
            let mut output = Map::new();
            output.insert("pattern".into(), json!(arguments.pattern));
            output.insert("source".into(), json!(stored.source));
            output.insert("operation".into(), json!(arguments.operation.to_string()));
            output.insert("answer".into(), json!(arguments.answer));
            let summary = if stored.added {
                format!(
                    "Saved approval: {} ({}), in {}.",
                    arguments.pattern, arguments.pattern.scope, stored.source
                )
            } else {
                format!(
                    "The approval {} ({}) was saved already, in {}.",
                    arguments.pattern, arguments.pattern.scope, stored.source
                )
            };
            Ok(Interacted::Checked(Checked { output, summary }))
        })
    }
}

/// The save's declaration over `store`: an idempotent write the kernel runs on its own
/// provider key, so a slow store fills only its own bulkhead.
pub(crate) fn capability(store: Arc<dyn ApprovalStore>) -> Result<CapabilityDecl, RegistryError> {
    let name =
        CapabilityName::new(APPROVAL_SAVE).map_err(|e| RegistryError::Schema(e.to_string()))?;
    let mut decl = CapabilityDecl::new(
        name,
        SchemaDoc::parse(INPUT)?,
        SchemaDoc::parse(OUTPUT)?,
        Effect::IdempotentWrite(Arc::new(Handler { store })),
        "kernel",
    );
    decl.describe = crate::describe::Describe {
        summary:
            "Save the approval an always reply offered, so the same Intent runs without asking."
                .into(),
        use_when: Some(
            "Never directly: the kernel submits it when a person replies always to an ask.".into(),
        ),
        avoid_when: Some("You mean to allow the action this time only: reply once.".into()),
        prerequisites: Vec::new(),
        example: Some(json!({
            "operation": "op_01JBQ8M7A4C6E8G0J274N6Q8S0",
            "answer": "attempt-1",
            "pattern": {"action": "machine.start.*", "principal": "example@mac", "resources": ["apple/int-9313"], "scope": "user"},
        })),
        arguments: crate::describe::arguments(&[
            (
                "operation",
                "The Operation whose ask was answered, its op_ ID.",
            ),
            ("answer", "The answer's key, attempt-<n>."),
            (
                "pattern",
                "The approval the ask offered: action, principal, resources and scope.",
            ),
        ]),
        cli: None,
    };
    Ok(decl)
}

/// The pattern a settled save's result names, to put back into the policy.
pub(crate) fn saved_pattern(checked: &Checked) -> Option<SavedPattern> {
    serde_json::from_value(checked.output.get("pattern")?.clone()).ok()
}

/// Submits the save of `pattern` for the reply keyed `answer` to `operation`'s ask, as
/// `by`, in the reply's transaction. Its Decision is the kernel's statement over the fact
/// that `by` replied `always` to an ask addressed to them; a policy layer may still deny
/// it, which refuses the reply.
pub(crate) fn submit(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    answer: &IntentKey,
    by: &Principal,
    pattern: SavedPattern,
    now: Timestamp,
) -> Result<OperationId, Abort> {
    let refuse = |message: String| {
        Abort::Refused(Box::new(Refusal::new(
            Code::Failed,
            reason::SW_APPROVAL_STORE,
            message,
        )))
    };
    let capability = CapabilityName::new(APPROVAL_SAVE).map_err(|e| refuse(e.to_string()))?;
    if core.registry.get(&capability).is_none() {
        return Err(refuse(
            "this daemon keeps no saved approvals, so an always reply has nowhere to go; reply once"
                .into(),
        ));
    }
    let arguments = serde_json::to_value(Arguments {
        operation,
        answer: answer.to_string(),
        pattern,
    })
    .map_err(|e| refuse(e.to_string()))?;
    let key = IntentKey::new(format!("approval-{operation}-{answer}"))
        .map_err(|e| refuse(e.to_string()))?;
    let intent = Intent {
        principal: by.clone(),
        delegation: None,
        parent: None,
        key,
        capability,
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: core
            .operation_of(operation)
            .map(|r| r.context.clone())
            .unwrap_or_default(),
    };
    let admitted = match pipeline::admit_with_cause(core, tx, intent, false, None, now)? {
        Admission::Existing(existing) => return Ok(existing),
        Admission::New(admitted) => *admitted,
    };
    let decided = admitted.decide_as_kernel(core, now)?;
    let recorded = decided
        .pin(core, now)?
        .acquire(core, tx, now)?
        .record(core, tx, now)?;
    Ok(recorded.operation)
}

/// The value of the fact the save's statement reads.
pub(crate) const REPLIED_ALWAYS: &str = "always";

/// The kernel's facts for a save question.
pub(crate) fn facts() -> crate::policy::ModuleFacts {
    crate::policy::ModuleFacts {
        source: "kernel".into(),
        facts: std::collections::BTreeMap::from([(
            "reply".to_owned(),
            Value::String(REPLIED_ALWAYS.to_owned()),
        )]),
    }
}
