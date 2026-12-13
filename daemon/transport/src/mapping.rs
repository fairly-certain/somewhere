//! The kernel's records as the contract's types, and the contract's Intents as the
//! kernel's. The kernel owns its records; this module is the one place that maps them, and
//! each answer is decoded as its wire type, so a record the contract cannot carry fails here
//! rather than on a client.

#[cfg(test)]
use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_contract as wire;
use sw_core::{DaemonInfo, Load, OperationRead};
use sw_digest::{Fold, Payload};
use sw_kernel::{
    CapabilityName, Code, Cursor, Delegation, EffectClass, GenerationMismatch, GenerationValue,
    Intent, IntentKey, OperationIntent, Principal, Reason, Refusal, Reply, Secret, Subject,
    ViewPage,
};

use crate::guard::Caller;
use crate::stream_metrics::{LoadMetrics, daemon_load_json};

/// The mapping's own reasons.
pub mod reason {
    use sw_kernel::Reason;

    /// An Intent sent to another authority: a retry goes to its accepting authority.
    pub const SW_INTENT_OTHER_AUTHORITY: Reason = Reason::new("SW_INTENT_OTHER_AUTHORITY");
    /// A payload digest that is not the arguments'.
    pub const SW_INTENT_PAYLOAD_DIGEST: Reason = Reason::new("SW_INTENT_PAYLOAD_DIGEST");
    /// A principal or delegation the caller may not name.
    pub const SW_INTENT_PRINCIPAL: Reason = Reason::new("SW_INTENT_PRINCIPAL");
    /// Members an Intent cannot have.
    pub const SW_INTENT_ARGUMENTS: Reason = Reason::new("SW_INTENT_ARGUMENTS");
    /// An Operation Intent this build does not deliver.
    pub const SW_CAPABILITY_UNKNOWN: Reason = Reason::new("SW_CAPABILITY_UNKNOWN");
}

fn bad(reason: Reason, message: impl Into<String>) -> Refusal {
    Refusal::new(Code::Failed, reason, message)
}

/// One Operation as the contract's `Operation`. `effect_of` names a child's effect class.
pub fn operation(
    read: &OperationRead,
    info: &DaemonInfo,
    effect_of: &dyn Fn(&CapabilityName) -> Option<EffectClass>,
) -> Result<wire::Operation, serde_json::Error> {
    let r = &read.record;
    let epoch = r.pinned.daemon_epoch.unwrap_or(info.epoch);
    let mut intent = Map::new();
    intent.insert("key".into(), json!(r.key));
    intent.insert("principal".into(), json!(r.principal.to_string()));
    if let Some(parent) = r.parent {
        intent.insert("parent".into(), json!(parent.to_string()));
    }
    let mut o = Map::new();
    o.insert("contract_version".into(), json!(wire::CONTRACT_VERSION));
    o.insert("id".into(), json!(r.id.to_string()));
    o.insert(
        "authority".into(),
        json!({"daemon": info.id.to_string(), "epoch": epoch}),
    );
    o.insert("intent".into(), Value::Object(intent));
    o.insert("capability".into(), json!(r.capability));
    o.insert("effect".into(), json!(r.effect));
    o.insert("arguments".into(), r.arguments.clone());
    o.insert("pinned".into(), serde_json::to_value(&r.pinned)?);
    o.insert("state".into(), json!(r.state.as_str()));
    if let Some(waiting) = &r.waiting {
        // An interaction's deadline and check instants carry their purpose, as Go's do.
        // A recurring read's wait names why it reads next, and that a trigger only
        // schedules an early read.
        let next_read = r.schedule.as_ref().and_then(|s| s.cause);
        let purpose = |subject: &sw_kernel::WaitSubject| match (subject, waiting.deadline) {
            (sw_kernel::WaitSubject::Time(at), Some(deadline)) if *at == deadline => {
                Some("attempt expiry")
            }
            (sw_kernel::WaitSubject::Time(_), Some(_)) => Some("check"),
            (sw_kernel::WaitSubject::Time(_), None)
                if r.capability.as_str() == sw_kernel::delegation::GRANT =>
            {
                Some("delegation expiry")
            }
            (sw_kernel::WaitSubject::Time(_), None) => next_read.map(|c| c.purpose()),
            (sw_kernel::WaitSubject::OperationTrigger(_), _) => {
                Some("trigger; schedules an early read")
            }
            // Why a handler waits on an event, such as a requirement that is not ready.
            (sw_kernel::WaitSubject::External(_), _) => waiting.purpose.as_deref(),
            _ => None,
        };
        let subjects: Vec<Value> = waiting
            .subjects
            .iter()
            .map(|s| {
                let mut subject =
                    json!({"subject": s.subject.to_string(), "satisfied": s.satisfied});
                if let Some(purpose) = purpose(&s.subject) {
                    subject["purpose"] = json!(purpose);
                }
                subject
            })
            .collect();
        let mut w = Map::new();
        // What the wait is on, from its first subject's kind (fixtures decision 18).
        if let Some(first) = waiting.subjects.first() {
            w.insert("on".into(), json!(first.subject.kind()));
        }
        w.insert("subjects".into(), Value::Array(subjects));
        w.insert("policy".into(), json!(waiting.policy));
        if let Some(until) = waiting.until {
            w.insert("until".into(), json!(until));
        }
        o.insert("waiting".into(), Value::Object(w));
        if let Some(interaction) = &waiting.interaction {
            o.insert("interaction".into(), serde_json::to_value(interaction)?);
        }
    }
    o.insert("cancel_requested".into(), json!(r.cancel_requested));
    o.insert("restarts".into(), json!(r.restarts));
    o.insert("restart_limit".into(), json!(r.restart_limit));
    let children: Vec<Value> = r
        .children
        .iter()
        .map(|c| {
            let mut child = Map::new();
            child.insert("key".into(), json!(c.key));
            child.insert("capability".into(), json!(c.capability));
            child.insert(
                "effect".into(),
                json!(effect_of(&c.capability).unwrap_or(EffectClass::RepeatableRead)),
            );
            if let Some(id) = c.id {
                child.insert("id".into(), json!(id.to_string()));
            }
            if c.background {
                child.insert("background".into(), json!(true));
            }
            Value::Object(child)
        })
        .collect();
    o.insert("children".into(), Value::Array(children));
    let leases: Vec<String> = r.leases.iter().map(ToString::to_string).collect();
    if !leases.is_empty() || !r.settled() {
        o.insert("leases".into(), json!(leases));
    }
    let decisions: Vec<String> = read.decisions.iter().map(ToString::to_string).collect();
    o.insert("decisions".into(), json!(decisions));
    o.insert("retention".into(), json!(r.retention));
    if let Some(schedule) = &r.schedule {
        let mut s = serde_json::to_value(&schedule.recorded)?;
        if let Some(next) = schedule.next_at {
            s["next_at"] = json!(next);
        }
        s["delayed_seconds"] = json!(schedule.delayed_seconds);
        o.insert("schedule".into(), s);
    }
    if r.retention == sw_kernel::Retention::LatestOnly && r.runs > 0 {
        // The previous distinct read as its result entry holds it.
        let previous = r
            .previous
            .and_then(|seq| read.journal.iter().find(|e| e.seq == seq))
            .and_then(|e| match &e.body {
                sw_kernel::Body::Result(result) => serde_json::to_value(result).ok(),
                _ => None,
            })
            .unwrap_or(Value::Null);
        o.insert(
            "retained".into(),
            json!({"runs": r.runs, "changes": r.changes, "previous": previous}),
        );
    }
    if let Some(compensation) = r.compensation {
        o.insert("compensation".into(), json!(compensation.to_string()));
    }
    if let Some(owner) = r.owner {
        o.insert("owner".into(), json!(owner.to_string()));
    }
    if let Some(delegation) = &r.delegation {
        // The kernel writes a delegation as the contract does, a proxy's members flat beside
        // the grant's.
        o.insert("delegation".into(), serde_json::to_value(delegation)?);
    }
    if let Some(result) = &r.result {
        let mut members = match serde_json::to_value(result)? {
            Value::Object(members) => members,
            _ => Map::new(),
        };
        members.remove("state");
        if members
            .get("artifacts")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            members.remove("artifacts");
        }
        o.insert("result".into(), Value::Object(members));
    }
    o.insert("accepted_at".into(), json!(r.accepted_at));
    let cursor = Cursor {
        authority: info.id,
        epoch,
        seq: r.cursor,
    };
    o.insert("cursor".into(), json!(cursor.to_string()));
    serde_json::from_value(Value::Object(o))
}

/// A View page as the contract's `View`.
pub fn view(page: &ViewPage) -> Result<wire::View, serde_json::Error> {
    let mut members = match serde_json::to_value(page)? {
        Value::Object(members) => members,
        _ => Map::new(),
    };
    if page.view == "machines"
        && let Some(rows) = members.get_mut("rows").and_then(Value::as_array_mut)
    {
        rows.iter_mut()
            .filter_map(Value::as_object_mut)
            .for_each(crate::emulators::project);
    }
    members.insert("contract_version".into(), json!(wire::CONTRACT_VERSION));
    members.entry("contradictions").or_insert_with(|| json!([]));
    serde_json::from_value(Value::Object(members))
}

/// Keep the same contract checks on page metadata, but move the already
/// decoded row objects into the response instead of rebuilding their JSON trees.
pub(crate) fn into_view(mut page: ViewPage) -> Result<wire::View, serde_json::Error> {
    let rows = std::mem::take(&mut page.rows);
    let mut wire = view(&page)?;
    wire.rows = rows
        .into_iter()
        .map(|row| match row {
            Value::Object(mut object) => {
                if page.view == "machines" {
                    crate::emulators::project(&mut object);
                }
                Ok(object)
            }
            other => serde_json::from_value(other),
        })
        .collect::<Result<_, _>>()?;
    Ok(wire)
}

/// The `readiness` View as a client reads it: each row the step as its check last read
/// it, with when it was checked and how fresh that is, rather than the keyed-latest
/// wrapper, brought to `now` by `live` when the composition gives one; only `subject`'s rows
/// when the request names one, in the order its checklist lists its steps.
pub fn readiness(
    page: &mut ViewPage,
    subject: Option<&str>,
    live: Option<&dyn crate::server::Readiness>,
    now: Timestamp,
) {
    let mut rows: Vec<Value> = page
        .rows
        .iter()
        .filter_map(|row| {
            let mut step = row.get("current")?.as_object()?.clone();
            if let Some(at) = row.get("observed_at") {
                step.insert("checked_at".into(), at.clone());
            }
            if let Some(freshness) = row.get("freshness") {
                step.insert("freshness".into(), freshness.clone());
            }
            Some(Value::Object(step))
        })
        .collect();
    if let Some(live) = live {
        live.at(&mut rows, now);
    }
    if let Some(subject) = subject {
        rows.retain(|step| step.get("subject").and_then(Value::as_str) == Some(subject));
        // A machine's checklist is covered by its instance's reads; the daemon's rows
        // update the View and carry no coverage of their own.
        page.coverage
            .retain(|c| c.source == subject || format!("machine:{}", c.source) == subject);
    }
    rows.sort_by_key(|row| {
        (
            row.get("subject")
                .and_then(Value::as_str)
                .map(str::to_owned),
            row.get("order").and_then(Value::as_u64),
        )
    });
    page.rows = rows;
}

/// The `peers` View as a client reads it: each row the peer as its enrolment, revocation or
/// quarantine recorded it, rather than the keyed-latest wrapper, as Go's peers fold
/// projects it.
pub fn peers(page: &mut ViewPage) {
    page.rows = page
        .rows
        .iter()
        .filter_map(|row| row.pointer("/current/peer").cloned())
        .collect();
}

/// The labels a catalogue row of the `daemon` View carries for this daemon's own row: it
/// owns itself, answers, and its freshness is its newest heartbeat's age, `heartbeat`, none
/// while it runs none. `GET /v1/daemon` answers the row without them, as its samples show.
pub fn own_labels(id: &str, heartbeat: Option<Timestamp>, now: Timestamp) -> Map<String, Value> {
    let health = sw_kernel::Health::of(heartbeat, now);
    let mut labels = Map::new();
    labels.insert("owner".into(), json!(id));
    labels.insert("origin".into(), json!(id));
    labels.insert("owner_freshness".into(), json!(health.freshness()));
    labels.insert("reachable".into(), json!(true));
    labels.insert("daemon_health".into(), json!(health.daemon_health()));
    if let Some(seen) = heartbeat {
        labels.insert("last_seen".into(), json!(seen));
    }
    labels
}

/// The `daemon` View: this daemon's one row, what it is and what it carries now, the file
/// it logs to when it names one, observed at its newest heartbeat, `heartbeat`, or its start
/// while it runs none.
pub fn daemon_view(
    info: &DaemonInfo,
    load: &Load,
    cursor: Cursor,
    now: Timestamp,
    log: Option<&std::path::Path>,
    heartbeat: Option<Timestamp>,
) -> Result<wire::View, serde_json::Error> {
    daemon_view_with_metrics(
        info,
        load,
        &LoadMetrics::default(),
        cursor,
        now,
        log,
        heartbeat,
    )
}

/// [`daemon_view`] with live transport stream and exchange metrics populated on the `load` row.
pub fn daemon_view_with_metrics(
    info: &DaemonInfo,
    load: &Load,
    metrics: &LoadMetrics,
    cursor: Cursor,
    now: Timestamp,
    log: Option<&std::path::Path>,
    heartbeat: Option<Timestamp>,
) -> Result<wire::View, serde_json::Error> {
    let id = info.id.to_string();
    let mut current = json!({
        "daemon": id,
        "epoch": info.epoch,
        "build": info.build,
        "api": {"min": wire::CONTRACT_VERSION, "max": wire::CONTRACT_VERSION},
        "protocol": info.protocol,
    });
    if let Some(log) = log {
        current["log"] = json!(log.display().to_string());
    }
    let fold: sw_digest::Digest<Fold> =
        sw_digest::digest(&json!({"view": "daemon", "builtin": true}).to_string())
            .map_err(serde::de::Error::custom)?;
    serde_json::from_value(json!({
        "contract_version": wire::CONTRACT_VERSION,
        "view": "daemon",
        "arguments": {"daemon": id},
        "fold": fold.to_string(),
        "cursor": cursor.to_string(),
        "budget": {"bytes": 16384},
        "coverage": [{
            "source": id,
            "status": "checked",
            "freshness": "current",
            "complete": true,
            "observed_at": now,
            "received_at": now,
        }],
        "omissions": {"rows": 0},
        "contradictions": [],
        "rows": [{
            "key": id,
            "source": id,
            "current": current,
            "previous": null,
            "changes": 0,
            "runs": 1,
            "observed_at": heartbeat.unwrap_or(info.started),
            "received_at": now,
            "freshness": "current",
            "load": daemon_load_json(load, metrics),
        }],
    }))
}

/// The members of a wire Intent the kernel reads, as JSON.
struct Sent {
    members: Map<String, Value>,
}

impl Sent {
    fn of(body: &wire::Intent) -> Result<Sent, Refusal> {
        match serde_json::to_value(body) {
            Ok(Value::Object(members)) => Ok(Sent { members }),
            _ => Err(bad(
                reason::SW_INTENT_ARGUMENTS,
                "the Intent is not a JSON object",
            )),
        }
    }

    fn text(&self, name: &str) -> Option<&str> {
        self.members.get(name).and_then(Value::as_str)
    }

    fn arguments(&self) -> Value {
        self.members
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new()))
    }

    fn key(&self) -> Result<IntentKey, Refusal> {
        IntentKey::new(self.text("key").unwrap_or_default()).map_err(|e| {
            Refusal::new(
                Code::Failed,
                sw_kernel::reason::SW_INTENT_KEY,
                e.to_string(),
            )
        })
    }

    /// The checks every Intent passes: the authority it was sent to, and the payload digest
    /// of its arguments.
    fn shape(&self, info: &DaemonInfo) -> Result<(), Refusal> {
        let authority = self.text("authority").unwrap_or_default();
        if authority != info.id.to_string() {
            return Err(bad(
                reason::SW_INTENT_OTHER_AUTHORITY,
                format!(
                    "this Intent was sent to {authority}; a retry goes to its accepting authority"
                ),
            ));
        }
        let arguments = self.arguments();
        let digest = sw_digest::digest::<Payload>(&arguments.to_string())
            .map_err(|e| bad(reason::SW_INTENT_ARGUMENTS, format!("the arguments: {e}")))?;
        let sent = self.text("payload_digest").unwrap_or_default();
        if sent != digest.to_string() {
            return Err(bad(
                reason::SW_INTENT_PAYLOAD_DIGEST,
                format!("the payload digest is {sent}, not the arguments' {digest}"),
            ));
        }
        Ok(())
    }

    /// The principal: the caller, or an agent run acting for the caller under a delegation.
    fn principal(&self, caller: &Caller) -> Result<(Principal, Option<Delegation>), Refusal> {
        let delegation =
            match self.members.get("delegation") {
                None | Some(Value::Null) => None,
                Some(value) => Some(serde_json::from_value::<Delegation>(value.clone()).map_err(
                    |e| bad(reason::SW_INTENT_PRINCIPAL, format!("the delegation: {e}")),
                )?),
            };
        let deny =
            |msg: String| Refusal::new(Code::DecisionDenied, reason::SW_INTENT_PRINCIPAL, msg);
        if delegation.as_ref().is_some_and(|d| d.proxy.is_some()) {
            return Err(deny("a proxy delegation is carried only between daemons, on the peer routes; send the Intent as yourself".into()));
        }
        let named = match self.text("principal") {
            None => caller.principal.clone(),
            Some(text) => text
                .parse::<Principal>()
                .map_err(|e| bad(reason::SW_INTENT_PRINCIPAL, e.to_string()))?,
        };
        if matches!(&named, Principal::Agent { harness, .. } if harness == "bundle") {
            return Err(deny(
                "a bundle principal is authenticated only on a bundle's own host channel".into(),
            ));
        }
        let acts_for_caller = delegation
            .as_ref()
            .is_some_and(|d| d.for_person == caller.principal);
        if named != caller.principal
            && !(matches!(named, Principal::Agent { .. }) && acts_for_caller)
        {
            return Err(deny(format!(
                "the socket's caller is {}; it may not send an Intent as {named}",
                caller.principal
            )));
        }
        Ok((named, delegation))
    }
}

/// The principal a socket caller's Intent runs as: the daemon for the socket owner's own
/// module lifecycle (`kernel.module.*`), which is the daemon's, as a give-way is; the caller
/// otherwise. An agent run, which carries a delegation, never runs as the daemon.
pub fn lifecycle_principal(
    principal: Principal,
    delegation: Option<&Delegation>,
    capability: &CapabilityName,
    info: &DaemonInfo,
) -> Principal {
    let lifecycle = capability.as_str().starts_with("kernel.module.");
    if lifecycle && delegation.is_none() && matches!(principal, Principal::Person(_)) {
        Principal::Daemon(info.id)
    } else {
        principal
    }
}

/// A root Intent as the kernel's, after the checks every Intent passes. `schema_in` is the
/// capability's input schema digest, none when no capability has the name.
pub fn intent(
    body: &wire::Intent,
    caller: &Caller,
    info: &DaemonInfo,
    schema_in: Option<String>,
) -> Result<Intent, Refusal> {
    let sent = Sent::of(body)?;
    let capability = CapabilityName::new(sent.text("capability").unwrap_or_default())
        .map_err(|e| bad(reason::SW_INTENT_ARGUMENTS, e.to_string()))?;
    let Some(schema_in) = schema_in else {
        return Err(Refusal::new(
            Code::UnknownCapability,
            sw_kernel::reason::SW_CAPABILITY_UNKNOWN,
            format!(
                "no capability {capability} is visible to {}",
                caller.principal
            ),
        ));
    };
    sent.shape(info)?;
    let schema = sent.text("schema").unwrap_or_default();
    if schema != schema_in {
        return Err(Refusal::stale(GenerationMismatch {
            subject: Subject::SchemaIn,
            id: Some(capability.to_string()),
            expected: GenerationValue::Content(schema.to_owned()),
            current: Some(GenerationValue::Content(schema_in)),
        }));
    }
    let (principal, delegation) = sent.principal(caller)?;
    let principal = lifecycle_principal(principal, delegation.as_ref(), &capability, info);
    let expires = sent
        .text("expires")
        .map(str::parse::<Timestamp>)
        .transpose()
        .map_err(|e| bad(reason::SW_INTENT_ARGUMENTS, format!("expires: {e}")))?;
    Ok(Intent {
        principal,
        delegation,
        parent: None,
        key: sent.key()?,
        capability,
        arguments: sent.arguments(),
        expires,
        preconditions: Vec::new(),
        context: caller.context.clone(),
    })
}

/// An Intent delivered to an Operation as the kernel's, after the checks every Intent passes.
/// The deliverer is the caller the guard authenticated, never a member of the body.
pub fn operation_intent(
    body: &wire::Intent,
    caller: &Caller,
    info: &DaemonInfo,
) -> Result<(OperationIntent, Principal, Option<Delegation>), Refusal> {
    let sent = Sent::of(body)?;
    sent.shape(info)?;
    let (principal, delegation) = sent.principal(caller)?;
    let key = sent.key()?;
    let arguments = sent.arguments();
    let capability = sent.text("capability").unwrap_or_default();
    let intent = operation_intent_of(capability, key, &arguments)?;
    Ok((intent, principal, delegation))
}

/// An Operation Intent for `to`, an Operation another daemon owns, as the Intent this daemon
/// carries there: its capability, key and arguments, as `by`, with `to` as its parent.
pub fn carried_operation_intent(
    body: &wire::Intent,
    to: sw_kernel::OperationId,
    by: Principal,
    delegation: Option<Delegation>,
) -> Result<Intent, Refusal> {
    let sent = Sent::of(body)?;
    let capability = CapabilityName::new(sent.text("capability").unwrap_or_default())
        .map_err(|e| bad(reason::SW_INTENT_ARGUMENTS, e.to_string()))?;
    Ok(Intent {
        principal: by,
        delegation,
        parent: Some(to),
        key: sent.key()?,
        capability,
        arguments: sent.arguments(),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    })
}

/// The most bytes a note's text holds, as `kernel.operation.note.v1`'s schema bounds it.
pub const NOTE_TEXT_LIMIT: usize = 2048;

/// `n` with a comma between each group of three digits, as a refusal names a size.
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A note's text and revision, or the refusal that names the one rule they broke, with the
/// measured value beside its bound.
fn note_arguments(arguments: &Value) -> Result<(String, u32), Refusal> {
    let refuse = |message: String| bad(reason::SW_INTENT_ARGUMENTS, message);
    let text = match arguments.get("text") {
        Some(Value::String(text)) => text,
        Some(_) => return Err(refuse("a note's text must be a string".into())),
        None => {
            return Err(refuse(
                "a note needs text: {\"text\": what you conclude, \"revision\": the notes the Operation has, 0 for its first}".into(),
            ));
        }
    };
    if text.trim().is_empty() {
        return Err(refuse("a note's text is empty".into()));
    }
    if text.len() > NOTE_TEXT_LIMIT {
        return Err(refuse(format!(
            "a note's text is {} bytes, over the limit of {} bytes by {}.",
            grouped(text.len()),
            grouped(NOTE_TEXT_LIMIT),
            grouped(text.len() - NOTE_TEXT_LIMIT)
        ))
        .with_hint("Shorten it: name evidence by its ev_ reference and Operations by their op_ IDs instead of quoting them, and send kernel.operation.note.v1 again."));
    }
    let Some(raw) = arguments.get("revision") else {
        return Err(refuse(
            "a note needs revision: the notes the Operation has, 0 for its first".into(),
        ));
    };
    let revision = raw.as_u64().and_then(|r| u32::try_from(r).ok()).ok_or_else(|| {
        refuse(format!("a note's revision is {raw}, which is not a count of notes: send the notes the Operation has, 0 for its first"))
    })?;
    Ok((text.clone(), revision))
}

/// The Operation Intent a capability names, from its key and arguments.
pub fn operation_intent_of(
    capability: &str,
    key: sw_kernel::IntentKey,
    arguments: &Value,
) -> Result<OperationIntent, Refusal> {
    let member = |name: &str| arguments.get(name).cloned();
    let intent = match capability {
        sw_names::KERNEL_OPERATION_CANCEL_V1 => OperationIntent::Cancel { key },
        sw_names::KERNEL_OPERATION_STEER_V1 => OperationIntent::Steer {
            key,
            arguments: member("arguments").unwrap_or_else(|| arguments.clone()),
        },
        sw_names::KERNEL_OPERATION_QUEUE_V1 => OperationIntent::Queue {
            key,
            arguments: member("arguments").unwrap_or_else(|| arguments.clone()),
        },
        sw_names::KERNEL_OPERATION_ANSWER_V1 => {
            // A reply to an ask, or for an interaction its one-time code, or nothing: the
            // kernel checks which one the waiting Operation takes. The code is held, never
            // logged.
            let shape = || {
                bad(
                    reason::SW_INTENT_ARGUMENTS,
                    "an answer is {\"reply\": once | always | reject}, {\"code\": <one-time code>} or {}",
                )
            };
            let members = arguments.as_object().ok_or_else(shape)?;
            if members.keys().any(|k| k != "reply" && k != "code") {
                return Err(shape());
            }
            let reply: Option<Reply> = member("reply")
                .map(|value| serde_json::from_value(value).map_err(|_| shape()))
                .transpose()?;
            let code = match member("code") {
                None => None,
                Some(Value::String(code)) => Some(Secret::new(code)),
                Some(_) => return Err(shape()),
            };
            OperationIntent::Answer { key, reply, code }
        }
        sw_names::KERNEL_OPERATION_UNDO_V1 => OperationIntent::Undo { key },
        sw_names::KERNEL_OPERATION_ABANDON_V1 => OperationIntent::Abandon {
            key,
            consequence: member("consequence")
                .and_then(|c| c.as_str().map(str::to_owned))
                .unwrap_or_default(),
        },
        sw_names::KERNEL_OPERATION_GIVE_WAY_V1 => OperationIntent::GiveWay { key },
        sw_kernel::RESOLVE => {
            let shape = || {
                bad(
                    reason::SW_INTENT_ARGUMENTS,
                    "a resolution is {\"resolution\": \"observe_again\", \"retry_under_original_attempt\" or \"release_with_absence\", \"evidence\": what it rests on, \"unknown\": the unknown op_ID, optional, the latest by default}; there is no force-success",
                )
            };
            let resolution: sw_kernel::Resolution =
                serde_json::from_value(member("resolution").ok_or_else(shape)?)
                    .map_err(|_| shape())?;
            let evidence = member("evidence")
                .and_then(|e| e.as_str().map(str::to_owned))
                .ok_or_else(shape)?;
            let operation = match member("unknown") {
                None | Some(Value::Null) => None,
                Some(Value::String(id)) => Some(id.parse().map_err(|_| shape())?),
                Some(_) => return Err(shape()),
            };
            OperationIntent::Resolve {
                key,
                resolution,
                evidence,
                operation,
            }
        }
        sw_kernel::restore::ESTABLISH => {
            let shape = || {
                bad(
                    reason::SW_INTENT_ARGUMENTS,
                    "an establishment is {\"evidence\": how the daemon the store was copied from was stopped and its access revoked}",
                )
            };
            let members = arguments.as_object().ok_or_else(shape)?;
            if members.keys().any(|k| k != "evidence") {
                return Err(shape());
            }
            let evidence = member("evidence")
                .and_then(|e| e.as_str().map(str::to_owned))
                .ok_or_else(shape)?;
            OperationIntent::Establish { key, evidence }
        }
        sw_names::KERNEL_OPERATION_TRIGGER_V1 => OperationIntent::Trigger { key },
        sw_kernel::describe::NOTE => {
            let (text, revision) = note_arguments(arguments)?;
            OperationIntent::Note {
                key,
                text,
                revision,
            }
        }
        other => {
            return Err(Refusal::new(
                Code::UnknownCapability,
                reason::SW_CAPABILITY_UNKNOWN,
                format!("{other} is not an Operation Intent this daemon delivers"),
            )
            .with_hint("The Operation Intents are kernel.operation.<cancel|steer|queue|answer|undo|abandon|give-way|trigger|note>.v1, to a resource's owner kernel.resource.resolve.v1, and to a restored daemon's transfer kernel.daemon.establish.v1; the registry View describes each."));
        }
    };
    Ok(intent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_rows_preserves_the_contract_and_rejects_non_objects() {
        let spec = sw_kernel::FoldSpec {
            view: "machines".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        };
        let cursor = Cursor {
            authority: sw_kernel::DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1),
            epoch: sw_kernel::Epoch::new(1),
            seq: sw_kernel::Seq::ZERO,
        };
        let mut page = sw_kernel::KeyedLatest::<String, Value>::new(spec.spec())
            .view(
                &spec,
                cursor,
                sw_kernel::Budget::default(),
                0,
                Timestamp::UNIX_EPOCH,
            )
            .expect("a page");
        page.rows = vec![
            json!({"key": "a", "nested": [1, null]}),
            json!({"key": "b"}),
        ];
        assert_eq!(
            json!(into_view(page.clone()).expect("owned view")),
            json!(view(&page).expect("borrowed view"))
        );
        let device = json!({"id":"emu-1", "platform":"android", "serial":"emulator-5554",
            "boot_id":"boot-id", "state":"ready", "headless":true, "controller":"idle", "adb_port":5555});
        page.rows[0]["current"] =
            json!({"machine":"boat/a", "metadata":{"sw.emulators":json!([device]).to_string()}});
        page.rows[1]["current"] = json!({"machine":"boat/b", "emulators":[device]});
        let projected = into_view(page.clone()).expect("owned machines");
        assert_eq!(
            json!(projected),
            json!(view(&page).expect("borrowed machines"))
        );
        for row in projected.rows {
            assert_eq!(row["current"]["emulators"], json!([device]));
        }
        page.rows.push(json!(42));
        assert!(into_view(page).is_err());
    }

    /// A step the composition reads at the moment of the read, as forged reads the disk
    /// headroom (F51).
    #[derive(Debug)]
    struct Headroom;

    impl crate::server::Readiness for Headroom {
        fn at(&self, steps: &mut Vec<Value>, now: Timestamp) {
            steps.retain(|s| s["key"] != "daemon#disk headroom");
            steps.push(json!({"key": "daemon#disk headroom", "subject": "daemon", "step": "disk headroom", "order": 5, "holds": false, "detail": "190 MiB free", "fix": null, "checked_at": now, "freshness": "current"}));
        }
    }

    /// The readiness View is brought to the moment of the read before it is cut to its
    /// subject: the step read now replaces the one its check last wrote, and is kept for
    /// its own subject only.
    #[test]
    fn the_readiness_view_takes_the_compositions_reading_now_before_its_subject_is_cut() {
        let now: Timestamp = "2026-11-10T10:00:00Z".parse().expect("an instant");
        let page = || {
            let spec = sw_kernel::FoldSpec {
                view: "readiness".into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            };
            let cursor = Cursor {
                authority: sw_kernel::DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1),
                epoch: sw_kernel::Epoch::new(1),
                seq: sw_kernel::Seq::ZERO,
            };
            let mut page = sw_kernel::KeyedLatest::<String, Value>::new(spec.spec())
                .view(&spec, cursor, sw_kernel::Budget::default(), 0, now)
                .expect("a page");
            let row = |key: &str, subject: &str, order: u64, detail: &str| json!({"key": key, "observed_at": "2026-11-10T09:00:00Z", "freshness": "current", "current": {"key": key, "subject": subject, "step": key, "order": order, "holds": true, "detail": detail, "fix": null}});
            page.rows = vec![
                row("daemon#disk headroom", "daemon", 5, "319 MiB free"),
                row("daemon#heartbeat", "daemon", 0, "runs"),
                row("vpn#profile", "vpn", 0, "installed"),
            ];
            page
        };
        let details = |page: &ViewPage| -> Vec<String> {
            page.rows
                .iter()
                .map(|r| {
                    format!(
                        "{} {}",
                        r["key"].as_str().unwrap_or(""),
                        r["detail"].as_str().unwrap_or("")
                    )
                })
                .collect()
        };

        let mut daemon = page();
        readiness(&mut daemon, Some("daemon"), Some(&Headroom), now);
        assert_eq!(
            details(&daemon),
            ["daemon#heartbeat runs", "daemon#disk headroom 190 MiB free"]
        );
        assert_eq!(daemon.rows[1]["checked_at"], json!(now));

        let mut vpn = page();
        readiness(&mut vpn, Some("vpn"), Some(&Headroom), now);
        assert_eq!(details(&vpn), ["vpn#profile installed"]);

        // Without a composition's reading the View is what the checks last wrote.
        let mut last = page();
        readiness(&mut last, Some("daemon"), None, now);
        assert_eq!(
            details(&last),
            ["daemon#heartbeat runs", "daemon#disk headroom 319 MiB free"]
        );
    }

    fn note(arguments: Value) -> Result<OperationIntent, Refusal> {
        operation_intent_of(
            sw_kernel::describe::NOTE,
            sw_kernel::IntentKey::new("note-1").expect("a key"),
            &arguments,
        )
    }

    /// A steer and a queue are their own Intents, each carrying the members it changes.
    #[test]
    fn a_steer_and_a_queue_name_their_own_intent() {
        let key = || sw_kernel::IntentKey::new("s-1").expect("a key");
        let arguments = json!({"arguments": {"offline": true}});
        let of = |capability| operation_intent_of(capability, key(), &arguments);
        let offline = json!({"offline": true});
        assert_eq!(
            of(sw_names::KERNEL_OPERATION_STEER_V1),
            Ok(OperationIntent::Steer {
                key: key(),
                arguments: offline.clone()
            })
        );
        assert_eq!(
            of(sw_names::KERNEL_OPERATION_QUEUE_V1),
            Ok(OperationIntent::Queue {
                key: key(),
                arguments: offline
            })
        );
    }

    /// A person's establishment of a restored daemon's ownership: its evidence and nothing
    /// else.
    #[test]
    fn an_establishment_names_its_evidence_and_nothing_else() {
        let establish = |arguments: Value| {
            operation_intent_of(
                sw_kernel::restore::ESTABLISH,
                sw_kernel::IntentKey::new("establish-1").expect("a key"),
                &arguments,
            )
        };
        let evidence = "The original host is powered off.";
        assert_eq!(
            establish(json!({"evidence": evidence})),
            Ok(OperationIntent::Establish {
                key: sw_kernel::IntentKey::new("establish-1").expect("a key"),
                evidence: evidence.into(),
            })
        );
        for refused in [json!({}), json!({"evidence": evidence, "force": true})] {
            assert!(establish(refused).is_err());
        }
    }

    /// A person's resolution of an owner (O5): the one resolution with its evidence, and
    /// nothing that forces success.
    #[test]
    fn a_resolution_names_its_action_and_evidence_and_force_success_is_refused() {
        let resolve = |arguments: Value| {
            operation_intent_of(
                sw_kernel::RESOLVE,
                sw_kernel::IntentKey::new("resolve-1").expect("a key"),
                &arguments,
            )
        };
        let evidence = "The runtime lists no int-9500.";
        assert_eq!(
            resolve(json!({"resolution": "release_with_absence", "evidence": evidence})),
            Ok(OperationIntent::Resolve {
                key: sw_kernel::IntentKey::new("resolve-1").expect("a key"),
                resolution: sw_kernel::Resolution::ReleaseWithAbsence,
                evidence: evidence.into(),
                operation: None,
            })
        );
        // F43: observe again and retry under the original attempt, each naming the unknown
        // Operation or, without one, the latest.
        let unknown = "op_01M6GYS6C0MN93TCM2XGHKFQGT";
        assert_eq!(
            resolve(
                json!({"resolution": "observe_again", "evidence": evidence, "unknown": unknown})
            ),
            Ok(OperationIntent::Resolve {
                key: sw_kernel::IntentKey::new("resolve-1").expect("a key"),
                resolution: sw_kernel::Resolution::ObserveAgain,
                evidence: evidence.into(),
                operation: Some(unknown.parse().expect("an op_ ID")),
            })
        );
        assert!(matches!(
            resolve(json!({"resolution": "retry_under_original_attempt", "evidence": evidence})),
            Ok(OperationIntent::Resolve {
                resolution: sw_kernel::Resolution::RetryUnderOriginalAttempt,
                operation: None,
                ..
            })
        ));
        for refused in [
            json!({"resolution": "force_success", "evidence": evidence}),
            json!({"resolution": "release_with_absence"}),
            json!({"resolution": "observe_again", "evidence": evidence, "unknown": 7}),
        ] {
            let refusal = resolve(refused).unwrap_err();
            assert_eq!(refusal.reason, reason::SW_INTENT_ARGUMENTS);
        }
    }

    /// Interface finding 4 of 2026-11-08: a note of 2,926 bytes was refused with the note's
    /// whole shape, which named no rule. Each refusal now names the one rule broken, and a
    /// bound names the measured value beside it.
    #[test]
    fn a_refused_note_names_the_rule_it_broke_and_a_bound_its_measure() {
        let long = note(json!({"text": "x".repeat(2926), "revision": 0})).unwrap_err();
        assert_eq!(long.reason, reason::SW_INTENT_ARGUMENTS);
        assert_eq!(
            long.message,
            "a note's text is 2,926 bytes, over the limit of 2,048 bytes by 878."
        );
        assert!(long.hint.as_deref().is_some_and(|h| h.contains("ev_")));
        let missing = note(json!({"text": "Done.", "operation": "op_x"})).unwrap_err();
        assert!(missing.message.contains("needs revision"), "{missing:?}");
        let negative = note(json!({"text": "Done.", "revision": -1})).unwrap_err();
        assert!(negative.message.contains("revision is -1"), "{negative:?}");
        let empty = note(json!({"text": "  ", "revision": 0})).unwrap_err();
        assert_eq!(empty.message, "a note's text is empty");
        let none = note(json!({"revision": 0})).unwrap_err();
        assert!(none.message.starts_with("a note needs text"), "{none:?}");
        let at_limit = note(json!({"text": "x".repeat(NOTE_TEXT_LIMIT), "revision": 1}));
        assert!(matches!(
            at_limit,
            Ok(OperationIntent::Note { revision: 1, .. })
        ));
    }

    /// Interface finding 1 of 2026-11-08: the daemon View names the file the daemon logs
    /// to, so sw daemon status reads it instead of assuming the default path.
    #[test]
    fn the_daemon_view_names_the_log_the_daemon_writes() {
        let started: Timestamp = "2026-11-08T09:00:00Z".parse().expect("a time");
        let daemon: sw_kernel::DaemonId = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().expect("an ID");
        let info = DaemonInfo {
            id: daemon,
            epoch: sw_kernel::Epoch::new(2),
            lifetime: "op_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().expect("an ID"),
            build: "forged dev unknown".into(),
            started,
            protocol: BTreeMap::new(),
        };
        let cursor = Cursor {
            authority: daemon,
            epoch: sw_kernel::Epoch::new(2),
            seq: sw_kernel::Seq::new(9),
        };
        let log = std::path::Path::new("/tmp/t20/.local/state/somewhere/swd.log");
        let view = serde_json::to_value(
            daemon_view(&info, &Load::default(), cursor, started, Some(log), None).expect("a View"),
        )
        .expect("JSON");
        assert_eq!(view["rows"][0]["current"]["log"], json!(log));
        let none = serde_json::to_value(
            daemon_view(&info, &Load::default(), cursor, started, None, None).expect("a View"),
        )
        .expect("JSON");
        assert!(none["rows"][0]["current"].get("log").is_none());
    }

    #[test]
    fn a_size_groups_its_digits_in_threes() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(878), "878");
        assert_eq!(grouped(2048), "2,048");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }

    #[test]
    fn external_socket_refuses_reserved_bundle_principal() {
        let caller = Caller {
            principal: Principal::Person("example@mac".into()),
            peer: crate::guard::Peer {
                uid: 1000,
                gid: 1000,
                pid: None,
            },
            context: sw_kernel::ContextId::default(),
            all_contexts: false,
            socket: None,
            remote_client: None,
        };
        let sent = Sent {
            members: json!({
                "principal": "agent:bundle/forge-doctor",
                "key": "spoof-bundle-1",
                "capability": "kernel.operation.note.v1",
                "arguments": {"operation": "op_01JBQ8K3N2Z5X7Y9W1V385T7R9", "text": "spoof"}
            })
            .as_object()
            .expect("json object")
            .clone(),
        };
        let err = sent
            .principal(&caller)
            .expect_err("bundle principal must be refused on external socket");
        assert_eq!(err.code, Code::DecisionDenied);
        assert_eq!(err.reason, reason::SW_INTENT_PRINCIPAL);
        assert!(
            err.message.contains("host channel"),
            "unexpected message: {}",
            err.message
        );
    }
}
