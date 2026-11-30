//! A person's part in an Operation (kernel.md, Decision; capabilities.md, "Interaction
//! requests"): the ask a Decision raises and the interaction a handler raises, each a wait
//! on its open attempt, answered by an Intent under the waiting Operation keyed by the
//! attempt, and listed in the `decisions` queue while it is open.
//!
//! - **The answer.** Only the open attempt may be answered, and only by the person it is
//!   addressed to: the ask's `to`, or the person an interaction's Operation acts for. Any
//!   other attempt, or a second answer to the same one, is `attempt-superseded`.
//! - **Deadlines.** An ask past its deadline applies its expiry policy. `escalate` asks the
//!   escalation person once, as the next attempt, with a deadline as long as the first;
//!   `fail` ends the Operation failed; `deny`, and any escalated ask that expires, end it
//!   denied. It is never silently allowed. An interaction past its deadline ends failed
//!   with a timeout: it is never assumed done.
//! - **Later attempts.** Every attempt an Operation waits on, an ask's included, has its
//!   own number, so a handler that asks again after an answer did not finish its step
//!   raises the next attempt, whose answer is the only one taken.

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_store::{Full, Txn};

use crate::attempt::AttemptNo;
use crate::entry::{Admitted, Body, NewEntry};
use crate::error::{Action, Code, Refusal};
use crate::id::OperationId;
use crate::interaction::{InteractionRequest, MAX_CODE, Secret};
use crate::kernel::{Abort, Core, Submitted};
use crate::operation::{Operation, Waiting};
use crate::pipeline::{self, Conclusion};
use crate::policy::SavedPattern;
use crate::principal::{IntentKey, Principal};
use crate::reason;
use crate::state::{Reply, TerminalKind, WaitPolicy, WaitSubject};

/// The open attempt a wait waits on: its last unsatisfied `attempt:` subject.
fn open_attempt(waiting: &Waiting) -> Option<AttemptNo> {
    waiting
        .subjects
        .iter()
        .rev()
        .filter(|s| !s.satisfied)
        .find_map(|s| match s.subject {
            WaitSubject::Attempt(_, n) => Some(n),
            WaitSubject::OperationSettled(_)
            | WaitSubject::OperationRead(_)
            | WaitSubject::OperationTrigger(_)
            | WaitSubject::LeaseReleased(_)
            | WaitSubject::LeaseFenced(_)
            | WaitSubject::Time(_)
            | WaitSubject::DaemonReachable(_)
            | WaitSubject::ResourceReleased(_)
            | WaitSubject::External(_) => None,
        })
}

/// The attempt an answer's key names: `attempt-<n>`, the one spelling of an attempt's key.
fn attempt_of(key: &IntentKey) -> Option<AttemptNo> {
    key.as_str()
        .strip_prefix("attempt-")?
        .parse::<std::num::NonZeroU32>()
        .ok()
        .map(AttemptNo::new)
        .filter(|n| n.key() == key.as_str())
}

/// The person who answers `record`'s open ask or interaction.
pub(crate) fn addressee(record: &Operation) -> Option<Principal> {
    if let Some(ask) = record.waiting.as_ref().and_then(|w| w.ask.as_ref()) {
        return ask.get("to")?.as_str()?.parse().ok();
    }
    record.interaction.as_ref()?;
    Some(
        record
            .delegation
            .as_ref()
            .map_or_else(|| record.principal.clone(), |d| d.for_person.clone()),
    )
}

fn arguments(message: impl Into<String>) -> Abort {
    Abort::Refused(Box::new(Refusal::new(
        Code::Failed,
        reason::SW_INTENT_ARGUMENTS,
        message,
    )))
}

fn superseded(record: &Operation, key: &IntentKey) -> Abort {
    let mut refusal = Refusal::new(
        Code::AttemptSuperseded,
        reason::SW_INTENT_ATTEMPT_SUPERSEDED,
        format!("{key} is not the current attempt of {}", record.id),
    )
    .with_hint(
        "Answer the newest attempt the decisions View names with kernel.operation.answer.v1.",
    );
    if !record.settled() {
        refusal
            .actions
            .push(Action::operation("Open the current request", record.id));
    }
    Abort::Refused(Box::new(refusal))
}

fn not_addressed(record: &Operation, to: &Principal, by: &Principal) -> Abort {
    Abort::Refused(Box::new(Refusal::new(
        Code::DecisionDenied,
        reason::SW_DECISION_DENIED,
        format!(
            "the request on {} is addressed to {to}, not {by}",
            record.id
        ),
    )))
}

/// An answer as it was delivered: the attempt it names, and a reply or a one-time code.
#[derive(Debug)]
pub(crate) struct Sent {
    pub(crate) key: IntentKey,
    pub(crate) reply: Option<Reply>,
    pub(crate) code: Option<Secret>,
}

/// An answer to the ask or the interaction `record` waits on, from `by`.
pub(crate) fn answer(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    sent: Sent,
    by: &Principal,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    if attempt_of(&sent.key).is_none() {
        return Err(Abort::Refused(Box::new(
            Refusal::new(
                Code::Failed,
                reason::SW_INTENT_ATTEMPT_KEY,
                format!(
                    "an answer is keyed attempt-<n>, as the decisions View's answer_key names it, not {}",
                    sent.key
                ),
            )
            .with_hint("Answer under the answer_key of the Operation's row in the decisions View."),
        )));
    }
    match record.waiting.as_ref() {
        Some(waiting) if waiting.ask.is_some() => {
            if sent.code.is_some() {
                return Err(arguments(
                    "an answer to an ask carries a reply, never a code",
                ));
            }
            answer_ask(core, tx, (record, waiting), sent.key, sent.reply, by, now)
        }
        _ => answer_interaction(core, tx, record, sent, by, now),
    }
}

fn answer_ask(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    (record, waiting): (&Operation, &Waiting),
    key: IntentKey,
    reply: Option<Reply>,
    by: &Principal,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    let Some(open) = open_attempt(waiting) else {
        return Err(superseded(record, &key));
    };
    if key.as_str() != open.key() {
        return Err(superseded(record, &key));
    }
    let Some(reply) = reply else {
        return Err(arguments("an answer to an ask is once, always or reject"));
    };
    let ask = waiting.ask.as_ref().unwrap_or(&Value::Null);
    let Some(to) = addressee(record) else {
        return Err(superseded(record, &key));
    };
    if *by != to {
        return Err(not_addressed(record, &to, by));
    }
    let offered: Vec<Reply> = ask
        .get("replies")
        .and_then(|r| serde_json::from_value(r.clone()).ok())
        .unwrap_or_default();
    if !offered.contains(&reply) {
        return Err(arguments(format!(
            "the ask on {} offers {offered:?}, not {reply:?}",
            record.id
        )));
    }
    let subject = WaitSubject::Attempt(record.id, open);
    if reply == Reply::Reject {
        let entry = NewEntry::new(
            record.id,
            now,
            Body::Admitted(Admitted::Answer {
                key,
                subject,
                reply: Some(reply),
                pinned: None,
                leases: Vec::new(),
                borrowed_leases: Vec::new(),
                owner: None,
            }),
        )?;
        core.append(tx, vec![entry])?;
        core.conclude(
            tx,
            record.id,
            Conclusion::failed(
                TerminalKind::Failed,
                Code::DecisionDenied,
                reason::SW_DECISION_REJECTED,
                format!("{to} rejected {}", record.capability),
            ),
            now,
        )?;
        return Ok(Submitted::Delivered {
            operation: record.id,
        });
    }
    let Some(decl) = core.decl_for(record) else {
        return Err(Abort::Refused(Box::new(Refusal::new(
            Code::StaleGeneration,
            reason::SW_RECOVERY_BLOCKED,
            format!("no handler for {}", record.capability),
        ))));
    };
    let pattern = (reply == Reply::Always)
        .then(|| {
            ask.get("offered")
                .and_then(|o| serde_json::from_value::<SavedPattern>(o.clone()).ok())
        })
        .flatten();
    if reply == Reply::Always && pattern.is_none() {
        return Err(arguments(format!(
            "the ask on {} offers no approval to save; reply once or reject",
            record.id
        )));
    }
    let recorded = pipeline::resume(record, decl, key.clone(), subject, reply)
        .pin(core)?
        .acquire(core, tx, now)?
        .record(core, tx, now)?;
    if let Some(pattern) = pattern {
        crate::approval::submit(core, tx, record.id, &key, by, pattern.clone(), now)?;
        // The next Decision reads it at once; the save makes it outlive the process.
        core.policy.saved = core
            .policy
            .saved
            .with(pattern)
            .map_err(|e| Refusal::new(Code::Failed, reason::SW_POLICY_FILE, e.to_string()))?;
    }
    Ok(Submitted::Delivered {
        operation: recorded.operation,
    })
}

fn answer_interaction(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    sent: Sent,
    by: &Principal,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    let Sent { key, reply, code } = sent;
    let waits_on_person = record
        .waiting
        .as_ref()
        .is_some_and(|w| w.interaction.is_some());
    let Some(state) = record
        .interaction
        .as_ref()
        .filter(|s| waits_on_person && s.open() && key.as_str() == s.attempt.key())
    else {
        return Err(superseded(record, &key));
    };
    let raised = &state.raised;
    if reply.is_some() {
        return Err(arguments(format!(
            "an answer to {} carries no reply",
            raised.describe()
        )));
    }
    match (&code, raised.secret_path.carries_code()) {
        (Some(code), true) if !code.is_empty() && code.len() <= MAX_CODE => {}
        (_, true) => {
            return Err(arguments(format!(
                "an answer to {} carries one code of 1 to {MAX_CODE} characters",
                raised.describe()
            )));
        }
        (Some(_), false) => {
            return Err(arguments(format!(
                "the secret for {} stays with the {}; the answer carries nothing",
                raised.describe(),
                serde_json::to_value(raised.place)
                    .ok()
                    .and_then(|v| v.as_str().map(|p| p.replace('_', " ")))
                    .unwrap_or_default()
            )));
        }
        (None, false) => {}
    }
    let Some(to) = addressee(record) else {
        return Err(superseded(record, &key));
    };
    if *by != to {
        return Err(not_addressed(record, &to, by));
    }
    let entry = NewEntry::new(
        record.id,
        now,
        Body::Admitted(Admitted::Answer {
            key,
            subject: WaitSubject::Attempt(record.id, state.attempt),
            reply: None,
            pinned: None,
            leases: Vec::new(),
            borrowed_leases: Vec::new(),
            owner: None,
        }),
    )?;
    core.append(tx, vec![entry])?;
    if let Some(code) = code {
        core.answers.insert(record.id, (state.attempt, code));
    }
    Ok(Submitted::Delivered {
        operation: record.id,
    })
}

/// Records the interaction `request` a handler raised for `operation`: a wait on its
/// attempt and deadline, and on the check instant when it names one. While the latest
/// attempt is still open for the same kind and consumer request it is raised again with its
/// deadline; otherwise it is the next attempt, numbered after every attempt the Operation
/// has waited on, with a deadline its expiry from now.
pub(crate) fn raise(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    request: &InteractionRequest,
    now: Timestamp,
) -> Result<(), Abort> {
    let Some(record) = core.records.get(&operation) else {
        return Ok(());
    };
    let (attempt, deadline) = match &record.interaction {
        Some(state) if state.same(request) => (state.attempt, state.deadline),
        _ => (
            std::num::NonZeroU32::new(record.attempts.saturating_add(1))
                .map_or(AttemptNo::FIRST, AttemptNo::new),
            now.checked_add(request.expiry).unwrap_or(now),
        ),
    };
    let mut subjects = vec![
        WaitSubject::Attempt(operation, attempt),
        WaitSubject::Time(deadline),
    ];
    let check = request
        .check
        .and_then(|every| now.checked_add(every).ok())
        .filter(|at| *at < deadline);
    if let Some(at) = check {
        subjects.push(WaitSubject::Time(at));
    }
    let entry = NewEntry::new(
        operation,
        now,
        Body::Admitted(Admitted::Wait {
            subjects,
            policy: WaitPolicy::Any,
            until: Some(check.unwrap_or(deadline)),
            purpose: None,
            ask: None,
            interaction: Some(request.block(attempt)),
            deadline: Some(deadline),
        }),
    )?;
    core.append(tx, vec![entry])?;
    Ok(())
}

/// An ask past its deadline: escalated once to the person its rule names, as the next
/// attempt with a deadline as long as the first, or ended by its expiry policy.
pub(crate) fn expire(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    waiting: &Waiting,
    now: Timestamp,
) -> Result<(), Abort> {
    let Some(ask) = &waiting.ask else {
        return Ok(());
    };
    let Some(deadline) = ask
        .get("deadline")
        .and_then(Value::as_str)
        .and_then(|d| d.parse::<Timestamp>().ok())
    else {
        return Ok(());
    };
    if deadline > now {
        return Ok(());
    }
    let attempt = open_attempt(waiting).unwrap_or(AttemptNo::FIRST);
    let on_expiry = ask
        .get("on_expiry")
        .and_then(Value::as_str)
        .unwrap_or("deny");
    let escalate_to = ask.get("escalate_to").and_then(Value::as_str);
    if let (Some(to), true) = (
        escalate_to,
        on_expiry == "escalate" && attempt == AttemptNo::FIRST,
    ) {
        let length = deadline.duration_since(waiting.since);
        let next = now.checked_add(length).unwrap_or(now);
        let mut escalated = ask.clone();
        if let Some(members) = escalated.as_object_mut() {
            members.insert(
                "escalated_from".into(),
                members.get("to").cloned().unwrap_or(Value::Null),
            );
            members.insert("to".into(), json!(to));
            members.insert("deadline".into(), json!(next));
        }
        let entry = NewEntry::new(
            record.id,
            now,
            Body::Admitted(Admitted::Wait {
                subjects: vec![WaitSubject::Attempt(record.id, attempt.next())],
                policy: WaitPolicy::Any,
                until: Some(next),
                ask: Some(escalated),
                interaction: None,
                deadline: None,
                purpose: None,
            }),
        )?;
        core.append(tx, vec![entry])?;
        return Ok(());
    }
    let conclusion = if on_expiry == "fail" {
        Conclusion::failed(
            TerminalKind::Failed,
            Code::Failed,
            reason::SW_DECISION_EXPIRED,
            "Nobody answered the ask before its deadline.",
        )
    } else {
        Conclusion::failed(
            TerminalKind::Failed,
            Code::DecisionDenied,
            reason::SW_DECISION_EXPIRED,
            "Nobody answered the ask before its deadline, so it is denied.",
        )
    };
    core.conclude(tx, record.id, conclusion, now)
}

/// An interaction whose attempt reached its deadline unanswered: failed with a timeout,
/// never assumed done.
pub(crate) fn expire_interaction(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<(), Abort> {
    let what = record
        .interaction
        .as_ref()
        .map_or_else(|| "the request".to_owned(), |s| s.raised.describe());
    core.conclude(
        tx,
        record.id,
        Conclusion::failed(
            TerminalKind::Failed,
            Code::Timeout,
            reason::SW_INTERACTION_EXPIRED,
            format!("Nobody answered {what} before its deadline."),
        ),
        now,
    )
}

/// The root of `record`'s tree, following its parents while this log holds them.
fn tree_root(core: &Core, record: &Operation) -> OperationId {
    let mut root = record.id;
    let mut parent = record.parent;
    while let Some(id) = parent {
        let Some(next) = core.records.get(&id) else {
            break;
        };
        root = next.id;
        parent = next.parent;
    }
    root
}

/// The `decisions` queue's row for an Operation another daemon owns and this one carried
/// there under a proxy, folded from its replicated journal: the same row as the owner's, with
/// the owner named as its `authority`, so the person answers it here and the answer is
/// carried there. None while it waits on nothing a person answers.
pub fn remote_row(
    record: &Operation,
    registry: &crate::registry::Registry,
    authority: &str,
) -> Option<Value> {
    if record.settled() {
        return None;
    }
    let resources = registry
        .get(&record.capability)
        .map(|d| {
            pipeline::resources_in(
                &crate::registry::AsWritten,
                d,
                &record.arguments,
                &record.context,
            )
        })
        .unwrap_or_default();
    let (_, mut row) = row_of(record, record.parent.unwrap_or(record.id), resources)?;
    row.as_object_mut()?
        .insert("authority".into(), json!(authority));
    Some(row)
}

/// The `decisions` queue's row for an Operation waiting on the open attempt of an ask or
/// an interaction, in the shape of `fixtures/view-decisions.json`.
fn row(core: &Core, record: &Operation) -> Option<(Timestamp, Value)> {
    let resources = core
        .registry
        .get(&record.capability)
        .map(|d| pipeline::resources(core, d, &record.arguments, &record.context))
        .unwrap_or_default();
    row_of(record, tree_root(core, record), resources)
}

/// [`row`] from the record, its tree's root and the resources its question names.
fn row_of(
    record: &Operation,
    tree_root: OperationId,
    resources: Vec<String>,
) -> Option<(Timestamp, Value)> {
    let waiting = record.waiting.as_ref()?;
    let mut asked_by = serde_json::Map::new();
    asked_by.insert("principal".into(), json!(record.principal.to_string()));
    if let Some(d) = &record.delegation {
        asked_by.insert("for".into(), json!(d.for_person.to_string()));
    }
    let common = json!({
        "operation": record.id.to_string(),
        "tree_root": tree_root.to_string(),
        "asked_by": Value::Object(asked_by),
        "action": record.capability.as_str(),
    });
    let mut row = common.as_object()?.clone();
    if !record.context.is_default() {
        row.insert("context".into(), json!(record.context.as_str()));
    }
    if let Some(ask) = &waiting.ask {
        let attempt = open_attempt(waiting)?;
        let deadline: Timestamp = ask.get("deadline")?.as_str()?.parse().ok()?;
        let namespace = record
            .capability
            .as_str()
            .split('.')
            .next()
            .unwrap_or_default();
        let (subject, summary) = match resources.first() {
            Some(first) => (
                format!("{namespace}:{first}"),
                format!("{}: {}.", record.capability, resources.join(", ")),
            ),
            None => (
                record.capability.to_string(),
                format!("{}.", record.capability),
            ),
        };
        let on_expiry = if attempt == AttemptNo::FIRST {
            ask.get("on_expiry").cloned().unwrap_or(json!("deny"))
        } else {
            json!("deny")
        };
        if let Some(decision) = record.decisions.first() {
            row.insert("decision".into(), json!(decision.to_string()));
        }
        row.insert("subject".into(), json!(subject));
        row.insert("summary".into(), json!(summary));
        row.insert(
            "replies".into(),
            ask.get("replies").cloned().unwrap_or(json!([])),
        );
        row.insert(
            "save_pattern".into(),
            ask.get("save_pattern").cloned().unwrap_or(Value::Null),
        );
        row.insert("asked_at".into(), json!(waiting.since));
        row.insert("deadline".into(), json!(deadline));
        row.insert("on_expiry".into(), on_expiry);
        if attempt == AttemptNo::FIRST
            && let Some(to) = ask.get("escalate_to")
        {
            row.insert("escalate_to".into(), to.clone());
        }
        if let Some(to) = ask.get("to") {
            row.insert("to".into(), to.clone());
        }
        row.insert("answer_key".into(), json!(attempt.key()));
        return Some((deadline, Value::Object(row)));
    }
    let state = record.interaction.as_ref().filter(|s| s.open())?;
    waiting.interaction.as_ref()?;
    row.insert("subject".into(), json!(state.raised.subject));
    row.insert("summary".into(), json!(state.raised.purpose));
    row.insert("replies".into(), json!([]));
    row.insert("save_pattern".into(), Value::Null);
    row.insert("asked_at".into(), json!(state.raised_at));
    row.insert("deadline".into(), json!(state.deadline));
    row.insert("on_expiry".into(), json!("fail"));
    row.insert("answer_key".into(), json!(state.attempt.key()));
    row.insert(
        "interaction".into(),
        serde_json::to_value(&state.raised).ok()?,
    );
    Some((state.deadline, Value::Object(row)))
}

/// The `decisions` queue: every Operation of this log in `context` waiting on the open
/// attempt of an ask or an interaction, grouped by tree root, the group with the earliest
/// deadline first and by deadline within a group.
pub(crate) fn rows(core: &Core, context: &crate::context::ContextId) -> Vec<Value> {
    let mut rows: Vec<(Timestamp, String, Value)> = core
        .records
        .values()
        .filter(|r| !r.settled() && &r.context == context)
        .filter_map(|r| {
            let (deadline, row) = row(core, r)?;
            let root = row.get("tree_root")?.as_str()?.to_owned();
            Some((deadline, root, row))
        })
        .collect();
    let mut first: std::collections::BTreeMap<String, Timestamp> = Default::default();
    for (deadline, root, _) in &rows {
        first
            .entry(root.clone())
            .and_modify(|d| *d = (*d).min(*deadline))
            .or_insert(*deadline);
    }
    rows.sort_by(|(da, ra, _), (db, rb, _)| (first.get(ra), ra, da).cmp(&(first.get(rb), rb, db)));
    rows.into_iter().map(|(_, _, row)| row).collect()
}
