//! Undo and abandon, the two Operation Intents that end what a person no longer wants
//! (kernel.md, Operation and Generation; fixtures decision 17,
//! `operation-undo-compensation.json`, `view-generations.json`; scenarios S14 and S15).
//!
//! Each is a state machine decided once from the record it is delivered to, and each
//! variant names the one transition the delivery makes:
//!
//! - [`UndoAt`]: an undo of an Operation that has not settled is refused, since what it did
//!   is not known yet; an Operation that already records a compensation answers it, so a
//!   repeated undo never reverses twice; a capability that declares no [`Compensation`] is
//!   refused `no-compensation`, naming the effect that remains; a compensation that finds
//!   nothing the Operation made is refused the same way with nothing remaining; otherwise
//!   the reverse Operation is submitted through the whole pipeline under the original's
//!   parent, with a Decision of its own, and the original records it as its compensation in
//!   the same transaction. Neither record is rewritten.
//! - [`AbandonAt`]: an Operation that has recorded its result has nothing left to abandon,
//!   the daemon's lifetime ends with its epoch, and an abandon records the consequence it
//!   leaves behind or nothing; an Operation in flight records the abandon, its live children
//!   are cancelled bottom-up, and it fails with the consequence as its error. Settling it
//!   releases its Leases, as any failure does.
//!
//! A compensation's outcome is the reverse Operation's own state, which [`Reversal`] reads
//! back for whoever shows the original.

use jiff::Timestamp;
use serde_json::{Map, Value, json};

pub(crate) use sw_kernel_types::{Reverse, Undone};

use crate::entry::{Admitted, Body, NewEntry};
use crate::error::{Action, Code, Refusal, RefusalDetail, UndoRefused};
use crate::id::OperationId;
use crate::intent::Intent;
use crate::kernel::{Abort, Core, Submitted};
use crate::operation::Operation;
use crate::pipeline::Conclusion;
use crate::principal::{CapabilityName, IntentKey};
use crate::reason;
use crate::state::{OperationState, Terminal, TerminalKind};

/// Where an undo stands against the Operation it is delivered to.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum UndoAt {
    /// The Operation has not settled: what it did is not known yet.
    Unsettled,
    /// An undo already made its compensation, which every later undo answers.
    Compensated(OperationId),
    /// Its capability declares no compensation: the effect named remains.
    Irreversible { remains: String },
    /// Its compensation finds nothing the Operation made.
    NoEffect { why: String },
    /// Its compensation cannot derive the reverse's arguments.
    Underivable { by: CapabilityName, why: String },
    /// The reverse Operation to submit.
    Reverse {
        capability: CapabilityName,
        arguments: Value,
    },
}

impl UndoAt {
    /// Decides where an undo of `record` stands, once.
    pub(crate) fn of(
        core: &Core,
        conn: &rusqlite::Connection,
        record: &Operation,
    ) -> Result<UndoAt, Abort> {
        if let Some(compensation) = record.compensation {
            return Ok(UndoAt::Compensated(compensation));
        }
        let (OperationState::Settled(_), Some(result)) = (&record.state, &record.result) else {
            return Ok(UndoAt::Unsettled);
        };
        let Some(compensation) = core
            .registry
            .get(&record.capability)
            .and_then(|d| d.compensation.clone())
        else {
            return Ok(UndoAt::Irreversible {
                remains: remains(record),
            });
        };
        let arguments = crate::pipeline::hydrate_arguments(conn, &record.arguments)?;
        let keeps_evidence = core.decl_for(record).is_some_and(|d| d.evidence);
        let native_ref = record
            .receipts
            .last()
            .and_then(|r| r.native.get("artifact"))
            .and_then(Value::as_str);
        let output =
            crate::pipeline::hydrate_result_output(conn, result, keeps_evidence, native_ref)?;
        let children = crate::composite::outcomes(core, conn, record)?;
        let undone = Undone {
            operation: record.id,
            arguments: &arguments,
            state: result.state,
            summary: &result.summary,
            output: &output,
            children: &children,
        };
        Ok(match (compensation.reverse)(&undone) {
            Ok(Reverse::With(arguments)) => UndoAt::Reverse {
                capability: compensation.capability,
                arguments: left_generation(core, record, arguments),
            },
            Ok(Reverse::NoEffect(why)) => UndoAt::NoEffect { why },
            Err(why) => UndoAt::Underivable {
                by: compensation.capability,
                why,
            },
        })
    }
}

/// The effect an Operation left, as its result names it, else its capability.
fn remains(record: &Operation) -> String {
    record
        .result
        .as_ref()
        .map(|r| r.summary.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| record.capability.to_string())
}

/// A `resource_generation` precondition in the reverse's arguments names the Generation the
/// undone Operation's settled effect left, not the one it read before it ran.
fn left_generation(core: &Core, record: &Operation, mut arguments: Value) -> Value {
    let left = core
        .journal_of(record.id)
        .iter()
        .rev()
        .find_map(|e| match &e.body {
            Body::Settled(settled) => settled.resource_generation,
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Admitted(_)
            | Body::EffectBegun(_)
            | Body::Receipt(_)
            | Body::Result(_)
            | Body::Published(_)
            | Body::Note(_)
            | Body::Resnapshot(_) => None,
        });
    if let (Some(members), Some(left)) = (arguments.as_object_mut(), left)
        && members.contains_key("resource_generation")
    {
        members.insert("resource_generation".into(), Value::from(left));
    }
    arguments
}

/// `no-compensation`, naming the effect that remains, so a client that rewinds files or a
/// conversation never claims to have undone it.
fn no_compensation(
    record: &Operation,
    reason: crate::Reason,
    message: String,
    hint: String,
    remains: String,
) -> Abort {
    let mut refusal = Refusal::new(Code::NoCompensation, reason, message).with_hint(hint);
    refusal.actions = vec![Action::view(
        "Show the Operation",
        "operation",
        json!({"operation": record.id.to_string()}),
    )];
    refusal.detail = Some(Box::new(RefusalDetail::Undo(UndoRefused {
        operation: record.id,
        capability: record.capability.clone(),
        remaining_effect: remains,
    })));
    refusal.into()
}

/// An undo delivered to `record`: the transition its [`UndoAt`] names.
pub(crate) fn undo(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    key: IntentKey,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    match UndoAt::of(core, tx, record)? {
        UndoAt::Unsettled => Err(Refusal::new(
            Code::Failed,
            reason::SW_OPERATION_UNSETTLED,
            format!(
                "{} has not settled, so what it did is not known yet; cancel it instead",
                record.id
            ),
        )
        .into()),
        UndoAt::Compensated(compensation) => Ok(Submitted::Existing {
            operation: compensation,
        }),
        UndoAt::Irreversible { remains } => {
            let message = format!(
                "{} cannot be undone by Somewhere: {} declares no compensation.",
                record.id, record.capability
            );
            let hint = format!(
                "Its effect remains: {remains} Reverse it where it was made, or leave it; rewinding files or a conversation does not undo it."
            );
            Err(no_compensation(
                record,
                reason::SW_UNDO_NO_COMPENSATION,
                message,
                hint,
                remains,
            ))
        }
        UndoAt::NoEffect { why } => Err(no_compensation(
            record,
            reason::SW_UNDO_NO_EFFECT,
            format!("{} has no effect to compensate: {why}.", record.id),
            "Nothing it did remains for Somewhere to reverse.".into(),
            "none".into(),
        )),
        UndoAt::Underivable { by, why } => Err(Refusal::new(
            Code::Failed,
            reason::SW_UNDO_ARGUMENTS,
            format!("{} cannot be reversed by {by}: {why}", record.id),
        )
        .into()),
        UndoAt::Reverse {
            capability,
            arguments,
        } => {
            // The reverse is the original principal's, under the same delegation and the
            // same parent, keyed by the undo itself: an undo sent again by its key names it.
            let intent = Intent {
                principal: record.principal.clone(),
                delegation: record.delegation.clone(),
                parent: record.parent,
                key: key.clone(),
                capability,
                arguments,
                expires: None,
                preconditions: Vec::new(),
                context: record.context.clone(),
            };
            let submitted = crate::kernel::submit(core, tx, intent, false, now)?;
            let entry = NewEntry::new(
                record.id,
                now,
                Body::Admitted(Admitted::Undo {
                    key,
                    compensation: Some(submitted.operation()),
                }),
            )?;
            core.append(tx, vec![entry])?;
            Ok(submitted)
        }
    }
}

/// How the reverse an undo made has ended, as the original shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reversal {
    /// The reverse Operation is still in flight, or waits on its own Decision.
    Reversing,
    /// It succeeded: the effect is reversed.
    Reversed,
    /// It ended otherwise, and the effect may remain.
    NotReversed(TerminalKind),
}

impl Reversal {
    /// How `compensation`, the reverse of an undone Operation, stands.
    pub fn of(compensation: &Operation) -> Reversal {
        match &compensation.state {
            OperationState::Live(_) => Reversal::Reversing,
            OperationState::Settled(Terminal::Succeeded) => Reversal::Reversed,
            OperationState::Settled(other) => Reversal::NotReversed(other.kind()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Reversal::Reversing => "reversing",
            Reversal::Reversed => "reversed",
            Reversal::NotReversed(_) => "not-reversed",
        }
    }
}

/// Where an abandon stands against the Operation it is delivered to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AbandonAt {
    /// Its result is recorded: nothing is left to abandon.
    Finished,
    /// The daemon's lifetime, which ends with its epoch.
    Lifetime,
    /// The abandon names no consequence; it must say what it leaves behind.
    NoConsequence,
    /// In flight: it fails with the consequence.
    InFlight { consequence: String },
}

impl AbandonAt {
    pub(crate) fn of(core: &Core, record: &Operation, consequence: &str) -> AbandonAt {
        let consequence = consequence.trim();
        if record.settled() || record.result.is_some() {
            AbandonAt::Finished
        } else if record.id == core.lifetime || record.capability.as_str() == crate::LIFETIME {
            AbandonAt::Lifetime
        } else if consequence.is_empty() {
            AbandonAt::NoConsequence
        } else {
            AbandonAt::InFlight {
                consequence: consequence.to_owned(),
            }
        }
    }
}

/// An abandon delivered to `record`: the transition its [`AbandonAt`] names.
pub(crate) fn abandon(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    key: IntentKey,
    consequence: &str,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    match AbandonAt::of(core, record, consequence) {
        AbandonAt::Finished => Err(Refusal::new(
            Code::Failed,
            reason::SW_OPERATION_FINISHED,
            format!(
                "{} already has its result; nothing is left to abandon",
                record.id
            ),
        )
        .into()),
        AbandonAt::Lifetime => Err(Refusal::new(
            Code::Failed,
            reason::SW_INTENT_PARENT,
            format!(
                "{} is a lifetime Operation, which ends with its epoch",
                record.id
            ),
        )
        .into()),
        AbandonAt::NoConsequence => Err(Refusal::new(
            Code::Failed,
            reason::SW_INTENT_ARGUMENTS,
            "an abandon records its consequence: {\"consequence\": \"...\"}",
        )
        .into()),
        AbandonAt::InFlight { consequence } => {
            abandoned(core, tx, record, key, consequence, now)?;
            Ok(Submitted::Delivered {
                operation: record.id,
            })
        }
    }
}

/// `InFlight → failed`: records the abandon and its consequence, cancels the live children
/// bottom-up, and fails the Operation with the consequence as its error.
pub(crate) fn abandoned(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    key: IntentKey,
    consequence: String,
    now: Timestamp,
) -> Result<(), Abort> {
    let entry = NewEntry::new(
        record.id,
        now,
        Body::Admitted(Admitted::Abandon {
            key,
            consequence: consequence.clone(),
        }),
    )?;
    core.append(tx, vec![entry])?;
    let cancelled = Conclusion::failed(
        TerminalKind::Cancelled,
        Code::Failed,
        reason::SW_CANCELLED,
        format!("its parent {} was abandoned", record.id),
    );
    for child in core.live_children(record) {
        core.abort(tx, child, &cancelled, None, now)?;
    }
    let mut failed = Conclusion::failed(
        TerminalKind::Failed,
        Code::Failed,
        reason::SW_OPERATION_ABANDONED,
        consequence.clone(),
    );
    failed.stated = Some(crate::interaction::Checked {
        output: Map::new(),
        summary: format!("Abandoned: {consequence}"),
    });
    core.conclude(tx, record.id, failed, now)
}
