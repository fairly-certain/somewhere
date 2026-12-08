//! OperationIntent delivery, authorization and steer/queue admission.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::Value;
use sw_store::{Full, Txn};

use crate::entry::{Admitted, Body, EntryKind, EntryRef, NewEntry};
use crate::error::{Code, KernelError, Refusal};
use crate::id::DecisionId;
use crate::intent::OperationIntent;
use crate::kernel::{Abort, Core, Submitted, last_begun};
use crate::operation::Operation;
use crate::pipeline::Conclusion;
use crate::policy::{ModuleFacts, Question};
use crate::principal::{IntentKey, Principal};
use crate::reason;
use crate::state::{TerminalKind, WhenBusy};

/// The kernel's statements about Operation Intents, read before the policy's own layers.
const OPERATION_INTENTS: &str = include_str!("../../policy/operation-intents.yaml");

/// The kernel's statements about Operation Intents as a layer.
pub(crate) fn operation_intents_layer() -> Result<crate::policy::Layer, KernelError> {
    crate::policy::Layer::parse("kernel:operation-intents", OPERATION_INTENTS)
        .map_err(|e| KernelError::Corrupt(e.to_string()))
}

/// Who `by` is to `record`: its principal, the person its delegation acts for, this daemon,
/// the person its open ask is addressed to after an escalation, another person, or other.
fn deliverer(core: &Core, record: &Operation, by: &Principal) -> &'static str {
    if *by == record.principal {
        "principal"
    } else if record
        .delegation
        .as_ref()
        .is_some_and(|d| d.for_person == *by)
    {
        "delegator"
    } else if *by == Principal::Daemon(core.daemon) {
        "daemon"
    } else if crate::ask::addressee(record).is_some_and(|to| to == *by) {
        "addressee"
    } else if matches!(by, Principal::Person(_)) {
        "person"
    } else if matches!(by, Principal::Agent { harness, .. } if harness == "bundle") {
        "bundle"
    } else {
        "other"
    }
}

/// Decides a delivered Intent as its own `kernel.operation.<kind>.v1` question and records
/// the Decision against the Operation it is delivered to. Anything but allow refuses it.
pub(super) fn decide_delivery(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    intent: &OperationIntent,
    by: &Principal,
    now: Timestamp,
) -> Result<(), Abort> {
    let question = Question {
        principal: by.clone(),
        delegation: None,
        action: intent.capability().to_owned(),
        effect_class: None,
        resources: vec![record.id.to_string()],
        destination: None,
        facts: Default::default(),
        intent: Some(crate::policy::IntentRef {
            parent: Some(record.id),
            key: intent.key().clone(),
        }),
        context: record.context.clone(),
    };
    let role = crate::owner::resolver(intent, by).unwrap_or_else(|| deliverer(core, record, by));
    let mut facts = BTreeMap::from([("deliverer".to_owned(), Value::String(role.to_owned()))]);
    if let OperationIntent::Resolve {
        resolution,
        operation,
        ..
    } = intent
    {
        // A resolution is delivered to the owner, the daemon's own Operation: who the
        // deliverer is to the unknown Operation it resolves decides what it may ask for. One
        // delivered to an unknown no owner holds can only release, which is the person's.
        let unknowns = crate::owner::unknowns(core, record.id);
        let unknown = match operation {
            Some(named) => unknowns.into_iter().find(|r| r.id == *named),
            None => unknowns.last().copied(),
        };
        let asked = unknown.map_or("none", |u| match deliverer(core, u, by) {
            role @ ("principal" | "delegator") => role,
            _ => "other",
        });
        facts.insert("asked".to_owned(), Value::String(asked.to_owned()));
        facts.insert(
            "resolution".to_owned(),
            Value::String(resolution.as_str().to_owned()),
        );
    }
    let facts = ModuleFacts {
        source: "kernel".into(),
        facts,
    };
    let mut policy = core.policy.clone();
    policy.layers.insert(0, core.operation_intents.clone());
    let id: DecisionId = core.new_id(now);
    let decision = crate::policy::evaluate(&question, &[facts], &policy, id, now);
    core.record_decision(tx, &decision, record.id)?;
    if decision.outcome != crate::policy::Effect::Allow {
        return Err(Abort::Refused(Box::new(
            Refusal::new(
                Code::DecisionDenied,
                reason::SW_DECISION_DENIED,
                format!(
                    "{by} may not deliver {} to {}",
                    intent.capability(),
                    record.id
                ),
            )
            .with_hint(format!(
                "Only the person or run that asked for {id}, or the person its delegation acts for, may: deliver {capability} to an Operation one of your own calls' results names, or ask the person to. The decisions View lists what waits on them.",
                id = record.id,
                capability = intent.capability(),
            )),
        )));
    }
    Ok(())
}

/// Whether `intent` was already admitted into `record`, by kind and key. A steer or queue
/// whose key was admitted with other arguments is a conflict: nothing is delivered.
pub(super) fn delivered(
    core: &Core,
    record: &Operation,
    intent: &OperationIntent,
) -> Result<bool, Refusal> {
    let key = intent.key();
    let journal = core.journal_of(record.id);
    if let OperationIntent::Steer { arguments, .. } | OperationIntent::Queue { arguments, .. } =
        intent
    {
        let admitted = journal.iter().find_map(|e| match (&e.body, intent) {
            (
                Body::Admitted(Admitted::Steer {
                    key: k,
                    arguments: a,
                    applied: None,
                }),
                OperationIntent::Steer { .. },
            )
            | (
                Body::Admitted(Admitted::Queue {
                    key: k,
                    arguments: a,
                    applied: None,
                }),
                OperationIntent::Queue { .. },
            ) if k == key => Some(a),
            _ => None,
        });
        return match admitted {
            None => Ok(false),
            Some(a) if a == arguments => Ok(true),
            Some(_) => Err(Refusal::new(
                Code::IntentConflict,
                reason::SW_INTENT_PAYLOAD_MISMATCH,
                format!("{key} was delivered to {} with other arguments", record.id),
            )),
        };
    }
    Ok(journal.iter().any(|e| match (&e.body, intent) {
        (Body::Admitted(Admitted::Cancel { key: k }), OperationIntent::Cancel { .. })
        | (Body::Admitted(Admitted::Steer { key: k, .. }), OperationIntent::Steer { .. })
        | (Body::Admitted(Admitted::Queue { key: k, .. }), OperationIntent::Queue { .. })
        // An interaction's answer records no reply and no code, so a second one cannot
        // be told from a retry: it is the answer's own to refuse.
        | (
            Body::Admitted(Admitted::Answer {
                key: k,
                reply: Some(_),
                ..
            }),
            OperationIntent::Answer { .. },
        )
        | (Body::Admitted(Admitted::Undo { key: k, .. }), OperationIntent::Undo { .. })
        | (Body::Admitted(Admitted::Abandon { key: k, .. }), OperationIntent::Abandon { .. })
        | (Body::Admitted(Admitted::GiveWay { key: k }), OperationIntent::GiveWay { .. })
        | (Body::Admitted(Admitted::Resolve { key: k, .. }), OperationIntent::Resolve { .. })
        | (
            Body::Admitted(Admitted::Establish { key: k, .. }),
            OperationIntent::Establish { .. },
        )
        | (
            Body::Admitted(Admitted::Trigger { key: Some(k), .. }),
            OperationIntent::Trigger { .. },
        ) => k == key,
        (
            Body::Note(crate::entry::Note { key: Some(k), .. }),
            OperationIntent::Note { .. },
        ) => k == key,
        _ => false,
    }))
}

fn state_refusal(record: &Operation, what: &str) -> Abort {
    Refusal::new(
        Code::Failed,
        reason::SW_OPERATION_STATE,
        format!("{} is {}; {what}", record.id, record.state.as_str()),
    )
    .into()
}

/// An Operation Intent admitted into its Operation.
pub(super) fn deliver(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    intent: OperationIntent,
    by: &Principal,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    let to = record.id;
    let delivered = Submitted::Delivered { operation: to };
    match intent {
        OperationIntent::Cancel { key } => {
            if record.settled() {
                return Err(state_refusal(
                    record,
                    "a settled Operation cannot be cancelled",
                ));
            }
            let entry = NewEntry::new(
                to,
                now,
                Body::Admitted(Admitted::Cancel { key: key.clone() }),
            )?;
            core.append(tx, vec![entry])?;
            core.interrupt(record);
            if let Some(grant) = crate::delegation::of_cancelled(core, record, now) {
                // Revoking a grant ends what still waits under its run.
                crate::delegation::revoked(core, tx, &grant, now)?;
            }
            let conclusion = Conclusion::failed(
                TerminalKind::Cancelled,
                Code::Failed,
                reason::SW_CANCELLED,
                "cancelled",
            );
            // Propagate cancellation to every live non-background child (composite or
            // `host.invoke` spawned) even while the parent's own effect is still running.
            for child in core.live_children(record) {
                core.abort(tx, child, &conclusion, None, now)?;
            }
            if !core.running.contains_key(&to) {
                // A parent whose child may end unknown (or is still executing) waits for
                // children to settle before releasing its Leases.
                let live_after = core
                    .live_children(record)
                    .into_iter()
                    .any(|c| core.running.contains_key(&c));
                let waits = live_after || crate::composite::child_may_end_unknown(core, record);
                // A reconcilable write whose effect may still land is looked up first by
                // the next step, and a composite that owns a cleanup settles once its
                // cleanup has; anything else ends now. A recurring read that waits for its
                // next read ends now too.
                let reads = crate::schedule::recurs(record);
                if (record.result.is_none() || reads)
                    && !core.must_reconcile(record)
                    && !core.cleans_up(record)
                    && !waits
                {
                    let mut own = crate::composite::cancelled_end(core, record, &conclusion);
                    if record.effect_open {
                        own.last_entry = last_begun(core, to).map(|(seq, _)| EntryRef {
                            seq,
                            kind: EntryKind::EffectBegun,
                        });
                    }
                    core.conclude(tx, to, own, now)?;
                }
            }
            Ok(delivered)
        }
        OperationIntent::Steer { key, arguments } => {
            steer(core, tx, record, key, arguments, false, now)
        }
        OperationIntent::Queue { key, arguments } => {
            steer(core, tx, record, key, arguments, true, now)
        }
        OperationIntent::Answer { key, reply, code } => crate::ask::answer(
            core,
            tx,
            record,
            crate::ask::Sent { key, reply, code },
            by,
            now,
        ),
        OperationIntent::Undo { key } => crate::undo::undo(core, tx, record, key, now),
        OperationIntent::Abandon { key, consequence } => {
            crate::undo::abandon(core, tx, record, key, &consequence, now)
        }
        OperationIntent::Trigger { key } => {
            if record.schedule.is_none() {
                return Err(Refusal::new(
                    Code::Failed,
                    reason::SW_OPERATION_NOT_RECURRING,
                    format!(
                        "{to} is not a recurring Operation; only a recurring read takes a trigger"
                    ),
                )
                .into());
            }
            if !crate::schedule::recurs(record) {
                return Err(Refusal::new(
                    Code::Failed,
                    reason::SW_OPERATION_FINISHED,
                    format!("{to} has ended; it reads nothing more"),
                )
                .into());
            }
            match crate::schedule::trigger(core, tx, record, Some(key), now)? {
                crate::schedule::Triggered::Recorded | crate::schedule::Triggered::AfterRead => {
                    Ok(delivered)
                }
                crate::schedule::Triggered::Already => Ok(Submitted::Existing { operation: to }),
            }
        }
        OperationIntent::Resolve {
            key,
            resolution,
            evidence,
            operation,
        } => {
            let asked = crate::owner::Asked {
                key,
                resolution,
                evidence,
                operation,
            };
            crate::owner::resolve(core, tx, record, asked, by, now)?;
            Ok(delivered)
        }
        OperationIntent::Establish { key, evidence } => {
            crate::restore::establish(core, tx, record, key, evidence, by, now)?;
            Ok(delivered)
        }
        OperationIntent::Note {
            key,
            text,
            revision,
        } => {
            if revision != record.notes {
                return Err(Refusal::new(
                    Code::StaleGeneration,
                    reason::SW_NOTE_REVISION,
                    format!(
                        "{to} has {} notes, not the {revision} this note was written against",
                        record.notes
                    ),
                )
                .with_hint(format!(
                    "Read the resume View's notes, then send it again with revision {}.",
                    record.notes
                ))
                .into());
            }
            let entry = NewEntry::new(
                to,
                now,
                Body::Note(crate::entry::Note {
                    by: by.clone(),
                    text,
                    key: Some(key),
                    revision: Some(revision + 1),
                }),
            )?;
            core.append(tx, vec![entry])?;
            Ok(delivered)
        }
        OperationIntent::GiveWay { key } => {
            if to != core.lifetime {
                return Err(state_refusal(
                    record,
                    "give-way is delivered to the daemon's lifetime",
                ));
            }
            let entry = NewEntry::new(to, now, Body::Admitted(Admitted::GiveWay { key }))?;
            core.append(tx, vec![entry])?;
            Ok(delivered)
        }
    }
}

/// A steer or queue, admitted when the capability's `when_busy` takes it, and applied at
/// the next safe boundary (Execute) with the members it replaces.
fn steer(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    key: IntentKey,
    arguments: Value,
    queue: bool,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    if record.settled() || record.result.is_some() {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_OPERATION_FINISHED,
            format!(
                "{} has recorded its result; a steer or queue no longer applies",
                record.id
            ),
        )
        .into());
    }
    let decl = core.decl_for(record);
    let when_busy = decl.as_ref().map_or(WhenBusy::Reject, |d| d.when_busy);
    let steerable = decl.map(|d| d.steerable.clone()).unwrap_or_default();
    let taken = match when_busy {
        WhenBusy::Steer => true,
        WhenBusy::Queue => queue,
        WhenBusy::Reject => false,
    };
    if !taken {
        let what = if queue { "queue" } else { "steer" };
        let mut refusal = Refusal::new(
            Code::WhenBusyRejected,
            reason::SW_WHEN_BUSY_REJECTED,
            format!(
                "{} declares when_busy {when_busy:?}; the {what} is refused",
                record.capability
            ),
        );
        refusal.detail = Some(Box::new(crate::error::RefusalDetail::WhenBusy(
            crate::error::WhenBusyRefused {
                operation: record.id,
                capability: record.capability.clone(),
                declared: when_busy,
                refused: what,
            },
        )));
        return Err(refusal.into());
    }
    let refused = crate::composite::unsteerable(&steerable, &arguments);
    if !refused.is_empty() {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_STEER_ARGUMENTS,
            format!(
                "{} lets a steer change only {}, not {}",
                record.capability,
                steerable.join(", "),
                refused.join(", ")
            ),
        )
        .into());
    }
    let admitted = if queue {
        Admitted::Queue {
            key,
            arguments,
            applied: None,
        }
    } else {
        Admitted::Steer {
            key,
            arguments,
            applied: None,
        }
    };
    core.append(
        tx,
        vec![NewEntry::new(record.id, now, Body::Admitted(admitted))?],
    )?;
    Ok(Submitted::Delivered {
        operation: record.id,
    })
}

impl super::Kernel {
    pub(super) fn commit_interrupted(
        &mut self,
        attempt: crate::attempt::Attempt,
        class: crate::state::EffectClass,
        timeout: Option<crate::pipeline_settle::TimeoutDetail>,
    ) -> Result<(), crate::error::KernelError> {
        let op = attempt.operation;
        let last = super::last_begun(&self.core, op).map(|(seq, _)| EntryRef {
            seq,
            kind: EntryKind::EffectBegun,
        });
        #[cfg(feature = "faults")]
        let unfenced = self.core.config.faults.planted.lost_worker_unfenced;
        #[cfg(not(feature = "faults"))]
        let unfenced = false;
        self.transact(|core, tx| {
            crate::pipeline_settle::apply_interrupted_attempt(
                core,
                tx,
                attempt,
                class,
                last,
                timeout.as_ref(),
                unfenced,
            )
        })?;
        self.core.running.remove(&op);
        if !(timeout.is_some() && class == crate::state::EffectClass::RepeatableRead) {
            self.core.interrupted.insert(op);
        }
        Ok(())
    }
}
