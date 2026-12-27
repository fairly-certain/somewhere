//! Operation-settled notification row projection (`RuleSource::Operations`).

use serde_json::{Map, Value, json};

use super::EndedBy;
use crate::entry::{Admitted, Body, Entry};
use crate::principal::Principal;
use crate::state::{Reply, TerminalKind};

/// The kinds of principal the operation-settled rule reads.
fn principal_kind(principal: &Principal, delegated: bool) -> &'static str {
    match principal {
        Principal::Person(_) if !delegated => "person",
        Principal::Person(_) | Principal::Agent { .. } => "agent",
        Principal::Daemon(_) => "daemon",
    }
}

/// A person's root write as the operation-settled rule observes it at `entry`, its
/// acceptance (the intent entry) or its settlement: its ID, capability, state, effect
/// class, principal kind, the machine its arguments name and, once settled, its summary,
/// how it ended and how long it ran from when it could run. The daemon's own Operations,
/// an agent's, children, recurring reads and the kernel's capabilities are not read.
pub(super) fn operation_row(journal: &[Entry], entry: &Entry) -> Option<Value> {
    let settled = match &entry.body {
        Body::Intent(_) => false,
        Body::Settled(_) => true,
        Body::Accepted(_)
        | Body::Admitted(_)
        | Body::EffectBegun(_)
        | Body::Receipt(_)
        | Body::Result(_)
        | Body::Published(_)
        | Body::Note(_)
        | Body::Resnapshot(_) => return None,
    };
    let (Some(first), Some(second)) = (journal.first(), journal.get(1)) else {
        return None;
    };
    let (Body::Accepted(accepted), Body::Intent(intent)) = (&first.body, &second.body) else {
        return None;
    };
    let kind = principal_kind(&accepted.principal, accepted.delegation.is_some());
    if kind != "person"
        || accepted.capability.as_str().starts_with("kernel.")
        || intent.parent.is_some()
        || intent.schedule.is_some()
    {
        return None;
    }
    let mut row = Map::new();
    row.insert("id".into(), json!(entry.operation.to_string()));
    row.insert("capability".into(), json!(accepted.capability.as_str()));
    row.insert("state".into(), json!("accepted"));
    row.insert("effect".into(), json!(intent.effect.as_str()));
    row.insert("principal_kind".into(), json!(kind));
    if let Some(machine) = intent.arguments.get("machine").and_then(Value::as_str) {
        row.insert("machine".into(), json!(machine));
    }
    if settled {
        let mut began = first.at;
        let mut cancelled = false;
        let mut result = None;
        for e in journal {
            match &e.body {
                Body::Admitted(admitted) => match admitted {
                    Admitted::Answer { reply, .. } => match reply {
                        Some(Reply::Once | Reply::Always) => began = e.at,
                        Some(Reply::Reject) | None => {}
                    },
                    Admitted::Cancel { .. } => cancelled = true,
                    Admitted::Steer { .. }
                    | Admitted::Queue { .. }
                    | Admitted::Undo { .. }
                    | Admitted::Abandon { .. }
                    | Admitted::GiveWay { .. }
                    | Admitted::Event { .. }
                    | Admitted::Wait { .. }
                    | Admitted::Progress { .. }
                    | Admitted::Child { .. }
                    | Admitted::Acquire { .. }
                    | Admitted::Resolve { .. }
                    | Admitted::Reopen { .. }
                    | Admitted::Establish { .. }
                    | Admitted::Repin { .. }
                    | Admitted::Resume { .. }
                    | Admitted::NextRead { .. }
                    | Admitted::Trigger { .. }
                    | Admitted::Read { .. }
                    | Admitted::Register { .. }
                    | Admitted::Step { .. }
                    | Admitted::Proxied { .. } => {}
                },
                Body::Result(r) => result = Some(r),
                Body::Accepted(_)
                | Body::Intent(_)
                | Body::EffectBegun(_)
                | Body::Receipt(_)
                | Body::Published(_)
                | Body::Settled(_)
                | Body::Note(_)
                | Body::Resnapshot(_) => {}
            }
        }
        let result = result?;
        row.insert("state".into(), json!(result.state));
        let summary = if result.summary.is_empty() {
            result.error.as_ref().map(|e| e.message.clone())
        } else {
            Some(result.summary.clone())
        };
        if let Some(summary) = summary {
            row.insert("summary".into(), json!(summary));
        }
        let ended = match result.error.as_ref() {
            Some(e) if e.reason == crate::reason::SW_DECISION_REJECTED => EndedBy::Rejection,
            _ if cancelled && result.state == TerminalKind::Cancelled => EndedBy::Cancel,
            _ => EndedBy::Run,
        };
        row.insert("ended_by".into(), json!(ended.as_str()));
        row.insert(
            "duration_seconds".into(),
            json!(entry.at.duration_since(began).as_secs().max(0)),
        );
    }
    Some(Value::Object(row))
}
