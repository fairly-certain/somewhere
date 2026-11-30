//! The journal exports (kernel.md, View; capabilities.md, "The protocol edge"): an
//! Operation tree's journal, the kernel's export View, written as an ATIF agent trajectory
//! and as OTLP/JSON spans. Each adapter is pinned to a dated revision, a protocol Generation
//! the daemon's lifetime pins as `atif@<revision>` and `otlp@<revision>`, and is replaced
//! whole when its convention moves.
//!
//! Both read only the tree's entries, their records and the sizes of the evidence their
//! results reference, in sequence order, with no clock: the same tree exports the same
//! bytes every time and after a restart. Neither carries a credential, a one-time code or a
//! body: a receipt's native answer, a child's output and a child's arguments are left out,
//! an interaction is named by its kind and attempt, an error by its code and reason, and an
//! evidence reference by its selector, digest and size. The root's arguments and output are
//! in, since they are the call a client made and what it returned, which an evaluation
//! reads.
//!
//! The readings, which follow the Go adapters' revision 2026-11-04.2:
//!
//! - ATIF (Harbor RFC 0001, the ATIF-v1.7 schema): one trajectory per root Operation, its
//!   session and trajectory IDs the root's and its agent the root's principal. Each entry is
//!   one step: an acceptance from a person a user step and from an agent run an agent step,
//!   each with the capability as its tool call; a result a system step whose observation
//!   answers that call; a note an agent step marked non-authoritative; a read a grant
//!   recorded a system step naming the View, the arguments' digest, the bytes and the
//!   cursor; every other entry a system step that names it.
//! - OTLP (the OTLP/JSON encoding of opentelemetry-proto trace v1): one span per Operation
//!   under one trace, the trace ID the first 16 bytes and each span ID the first 8 bytes of
//!   the SHA-256 of the root's and the Operation's IDs; a span starts at its first entry and
//!   ends at its last; one event per entry. A receipt that answers a reconciliation which
//!   found the effect pending, absent or unknown is named `receipt.<disposition>`, since it
//!   records no effect.

use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use sw_kernel::export::{Evidence, FORMAT_ATIF, FORMAT_OTLP_JSON, Tree};
use sw_kernel::{Admitted, Body, Code, Entry, Operation, Principal, Reason, Refusal};

/// The trajectory adapter's revision, following ATIF-v1.7.
pub const ATIF_REVISION: &str = "2026-11-08.1";
/// The span adapter's revision, following OTLP/JSON trace v1.
pub const OTLP_REVISION: &str = "2026-11-08.1";

const ATIF_SCHEMA: &str = "ATIF-v1.7";

/// The export adapters' revisions as the daemon's protocol Generations.
pub fn revisions() -> [(&'static str, &'static str); 2] {
    [("atif", ATIF_REVISION), ("otlp", OTLP_REVISION)]
}

/// A format the export View writes, with its pinned revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Atif,
    OtlpJson,
}

impl Format {
    /// The format a query names.
    pub fn parse(text: &str) -> Result<Format, Refusal> {
        match text {
            FORMAT_ATIF => Ok(Format::Atif),
            FORMAT_OTLP_JSON => Ok(Format::OtlpJson),
            other => Err(Refusal::new(
                Code::Failed,
                sw_kernel::reason::SW_EXPORT_FORMAT,
                format!(
                    "the export formats are {FORMAT_ATIF} and {FORMAT_OTLP_JSON}, not {other:?}"
                ),
            )
            .with_hint("Read sw://views/export?operation=<op_ ID>&format=atif.")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Format::Atif => FORMAT_ATIF,
            Format::OtlpJson => FORMAT_OTLP_JSON,
        }
    }

    /// The revision the document follows, as the daemon pins it.
    pub fn revision(self) -> String {
        match self {
            Format::Atif => format!("atif@{ATIF_REVISION}"),
            Format::OtlpJson => format!("otlp@{OTLP_REVISION}"),
        }
    }

    /// The tree written in this format.
    pub fn write(self, tree: &Tree) -> Value {
        match self {
            Format::Atif => atif(tree),
            Format::OtlpJson => otlp(tree),
        }
    }
}

/// An instant as the trajectory writes it: RFC 3339 in UTC with nine fractional digits.
fn instant(at: jiff::Timestamp) -> String {
    jiff::fmt::temporal::DateTimePrinter::new()
        .precision(Some(9))
        .timestamp_to_string(&at)
}

/// An Operation's output as its caller reads it: the `machine` object when it has one, as
/// the contract's results name their machine data, else every output member. A `machine`
/// that only names the machine is one member among the rest.
pub fn machine_data(output: &Map<String, Value>) -> Option<Value> {
    if output.is_empty() {
        return None;
    }
    Some(
        output
            .get("machine")
            .filter(|m| m.is_object())
            .cloned()
            .unwrap_or_else(|| Value::Object(output.clone())),
    )
}

fn exported(evidence: &[Evidence]) -> (Vec<Value>, u64) {
    let total = evidence.iter().map(|e| e.bytes).sum();
    let refs = evidence
        .iter()
        .map(|e| {
            let mut out = json!({
                "ref": e.reference.to_string(),
                "operation": e.operation.to_string(),
                "content": e.content.to_string(),
                "bytes": e.bytes,
            });
            if !e.selector.is_empty() {
                out["selector"] = json!(e.selector);
            }
            out
        })
        .collect();
    (refs, total)
}

/// The digest of a steer's arguments, which an export names instead of them.
fn arguments_digest(arguments: &Value) -> String {
    sw_digest::digest::<sw_digest::Payload>(&arguments.to_string())
        .map(|d| d.to_string())
        .unwrap_or_default()
}

/// An entry named for an export, without its bodies.
fn describe(entry: &Entry) -> String {
    match &entry.body {
        Body::Intent(intent) => format!("Recorded the Intent, {}.", intent.effect.as_str()),
        Body::Admitted(admitted) => match admitted {
            Admitted::Read { view, bytes, .. } => format!("Read the {view} View, {bytes} bytes."),
            Admitted::Child { child } => {
                format!("Admitted child {} ({}).", child.key, child.capability)
            }
            Admitted::Steer {
                key,
                applied: Some(at),
                ..
            }
            | Admitted::Queue {
                key,
                applied: Some(at),
                ..
            } => format!(
                "Applied {} {key} at {}.",
                admitted.intent(),
                serde_json::to_value(at)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            ),
            Admitted::Steer { key, .. } | Admitted::Queue { key, .. } => {
                format!("Admitted {} {key}.", admitted.intent())
            }
            Admitted::Wait {
                interaction: Some(interaction),
                ..
            } => format!(
                "Admitted wait: {} attempt-{}.",
                serde_json::to_value(interaction.kind)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default(),
                interaction.attempt.get()
            ),
            Admitted::Register { manifest, .. } => {
                format!("Registered the run's own {}.", manifest.capability)
            }
            other => format!("Admitted {}.", other.intent()),
        },
        Body::EffectBegun(begun) => format!("Began the effect, restart {}.", begun.restart.get()),
        Body::Receipt(receipt) => format!("Received a receipt from {}.", receipt.provider),
        Body::Published(published) => format!("Published to {}.", published.views.join(", ")),
        Body::Settled(_) => "Settled.".into(),
        Body::Resnapshot(_) => "Compacted.".into(),
        Body::Accepted(_) | Body::Result(_) | Body::Note(_) => entry.kind().as_str().into(),
    }
}

/// The tree as an ATIF trajectory.
fn atif(tree: &Tree) -> Value {
    let Some(root) = tree.root() else {
        return Value::Null;
    };
    let mut steps: Vec<Value> = Vec::new();
    // A call's arguments are the ones its Intent was accepted with, not the record's, which
    // a steer may have changed since; that steer is a step of its own.
    let called = |id| {
        tree.entries.iter().find_map(|e| match &e.body {
            Body::Intent(intent) if e.operation == id => Some(intent.arguments.clone()),
            _ => None,
        })
    };
    for entry in &tree.entries {
        let Some(op) = tree.operation(entry.operation) else {
            continue;
        };
        let mut sw = json!({
            "operation": op.id.to_string(),
            "seq": entry.seq.get(),
            "kind": entry.kind().as_str(),
        });
        let mut step = json!({
            "step_id": steps.len() + 1,
            "timestamp": instant(entry.at),
            "source": "system",
        });
        let message = match &entry.body {
            Body::Accepted(accepted) => {
                step["source"] = json!(match accepted.principal {
                    Principal::Agent { .. } => "agent",
                    Principal::Person(_) | Principal::Daemon(_) => "user",
                });
                let arguments = if op.parent.is_none() {
                    called(op.id)
                        .filter(Value::is_object)
                        .unwrap_or_else(|| json!({}))
                } else {
                    json!({})
                };
                step["tool_calls"] = json!([{
                    "tool_call_id": op.id.to_string(),
                    "function_name": accepted.capability.as_str(),
                    "arguments": arguments,
                }]);
                format!(
                    "{} asked for {} under key {}.",
                    accepted.principal, accepted.capability, accepted.key
                )
            }
            Body::Result(result) => {
                let content = match (&result.error, op.parent.is_none()) {
                    (Some(error), _) => format!(
                        "{}: {} ({})",
                        result.state.as_str(),
                        error.code,
                        error.reason
                    ),
                    (None, true) => match machine_data(&result.output) {
                        Some(data) => format!("{}\n{data}", result.summary),
                        None => result.summary.clone(),
                    },
                    (None, false) => result.summary.clone(),
                };
                step["observation"] = json!({"results": [{
                    "source_call_id": op.id.to_string(),
                    "content": content.trim(),
                }]});
                let evidence = tree.evidence.get(&op.id).map_or(&[][..], Vec::as_slice);
                let (refs, total) = exported(evidence);
                sw["state"] = json!(result.state.as_str());
                sw["evidence"] = json!(refs);
                sw["evidence_bytes"] = json!(total);
                format!("{} {}.", op.capability, result.state.as_str())
            }
            Body::Note(note) => {
                step["source"] = json!("agent");
                sw["authoritative"] = json!(false);
                note.text.clone()
            }
            Body::Admitted(Admitted::Read {
                view,
                arguments_digest,
                bytes,
                cursor,
            }) => {
                sw["read"] = json!({
                    "view": view,
                    "arguments_digest": arguments_digest.to_string(),
                    "bytes": bytes,
                    "cursor": cursor.to_string(),
                });
                describe(entry)
            }
            Body::Admitted(
                admitted @ (Admitted::Steer {
                    key,
                    arguments,
                    applied,
                }
                | Admitted::Queue {
                    key,
                    arguments,
                    applied,
                }),
            ) => {
                let mut steer =
                    json!({"key": key.as_str(), "arguments_digest": arguments_digest(arguments)});
                if let Some(at) = applied {
                    steer["applied"] = json!(at);
                }
                sw[admitted.intent()] = steer;
                describe(entry)
            }
            _ => describe(entry),
        };
        step["message"] = json!(message);
        step["extra"] = json!({"sw": sw});
        steps.push(step);
    }
    let total = steps.len();
    json!({
        "schema_version": ATIF_SCHEMA,
        "session_id": root.id.to_string(),
        "trajectory_id": root.id.to_string(),
        "agent": {"name": root.principal.to_string(), "version": format!("sw-journal@{ATIF_REVISION}")},
        "steps": steps,
        "final_metrics": {"total_steps": total},
        "extra": {"sw": {
            "authority": tree.daemon.to_string(),
            "operation": root.id.to_string(),
            "revision": Format::Atif.revision(),
        }},
    })
}

fn hash(id: &str, bytes: usize) -> String {
    let sum = Sha256::digest(id.as_bytes());
    sum.iter().take(bytes).map(|b| format!("{b:02x}")).collect()
}

fn text(key: &str, value: impl Into<String>) -> Value {
    json!({"key": key, "value": {"stringValue": value.into()}})
}

fn int(key: &str, value: u64) -> Value {
    json!({"key": key, "value": {"intValue": value.to_string()}})
}

/// The OTLP status of an Operation: ok once it succeeded, an error once it ended otherwise,
/// unset while it runs.
fn status(op: &Operation) -> Value {
    match (&op.state, &op.result) {
        (sw_kernel::OperationState::Settled(sw_kernel::Terminal::Succeeded), _) => {
            json!({"code": 1})
        }
        (sw_kernel::OperationState::Settled(_), Some(result)) => {
            let message = result.error.as_ref().map_or_else(
                || op.state.as_str().to_owned(),
                |e| format!("{} {}", e.code, e.reason),
            );
            json!({"code": 2, "message": message})
        }
        (sw_kernel::OperationState::Settled(_), None) => {
            json!({"code": 2, "message": op.state.as_str()})
        }
        (sw_kernel::OperationState::Live(_), _) => json!({"code": 0}),
    }
}

/// The tree as an OTLP/JSON `ExportTraceServiceRequest`.
fn otlp(tree: &Tree) -> Value {
    let Some(root) = tree.root() else {
        return Value::Null;
    };
    let trace = hash(&root.id.to_string(), 16);
    let mut spans = Vec::new();
    for op in &tree.operations {
        let id = op.id.to_string();
        let mut attributes = vec![
            text("sw.operation.id", &id),
            text("sw.capability", op.capability.as_str()),
            text("sw.effect", op.effect.as_str()),
            text("sw.state", op.state.as_str()),
            text("sw.principal", op.principal.to_string()),
            text("sw.intent.key", op.key.as_str()),
            int("sw.restarts", u64::from(op.restarts.get())),
        ];
        if let Some(delegation) = &op.delegation {
            attributes.push(text("sw.delegation.for", delegation.for_person.to_string()));
            attributes.push(text("sw.delegation.ceiling", &delegation.ceiling));
        }
        if op.schedule.is_some() {
            // A recurring read waits for its next read by design and never settles.
            attributes.push(text("sw.recurring", "true"));
        }
        let mut events = Vec::new();
        let (mut start, mut end) = (None, None);
        for entry in tree.entries.iter().filter(|e| e.operation == op.id) {
            let at = entry.at.as_nanosecond().to_string();
            start.get_or_insert_with(|| at.clone());
            end = Some(at.clone());
            let mut name = entry.kind().as_str().to_owned();
            let mut event = vec![int("sw.seq", entry.seq.get())];
            match &entry.body {
                Body::Admitted(admitted) => {
                    name = format!("{name}.{}", admitted.intent());
                    match admitted {
                        Admitted::Child { child } => {
                            event.push(text("sw.child.key", child.key.as_str()));
                            event.push(text("sw.child.capability", child.capability.as_str()));
                        }
                        Admitted::Read {
                            view,
                            bytes,
                            cursor,
                            ..
                        } => {
                            event.push(text("sw.read.view", view));
                            event.push(int("sw.read.bytes", *bytes));
                            event.push(text("sw.read.cursor", cursor.to_string()));
                        }
                        Admitted::Steer {
                            key,
                            arguments,
                            applied,
                        }
                        | Admitted::Queue {
                            key,
                            arguments,
                            applied,
                        } => {
                            event.push(text("sw.steer.key", key.as_str()));
                            event.push(text(
                                "sw.steer.arguments_digest",
                                arguments_digest(arguments),
                            ));
                            if let Some(at) = applied {
                                event.push(json!({"key": "sw.steer.applied", "value": {"stringValue": at}}));
                            }
                        }
                        _ => {}
                    }
                }
                // A reconciliation's answer that found nothing completed is not an effect's
                // receipt: its event names what it found, so a span's receipts count effects.
                Body::Receipt(receipt) => {
                    if let Some(found) = receipt
                        .disposition
                        .filter(|d| *d != sw_kernel::DispositionKind::Completed)
                    {
                        let found = serde_json::to_value(found)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_default();
                        name = format!("{name}.{found}");
                    }
                }
                Body::Result(_) => {
                    let evidence = tree.evidence.get(&op.id).map_or(&[][..], Vec::as_slice);
                    let (refs, total) = exported(evidence);
                    event.push(int("sw.evidence.count", refs.len() as u64));
                    event.push(int("sw.evidence.bytes", total));
                }
                Body::Note(note) => {
                    event.push(text("sw.note.by", note.by.to_string()));
                    event.push(json!({"key": "sw.authoritative", "value": {"boolValue": false}}));
                }
                _ => {}
            }
            events.push(json!({"timeUnixNano": at, "name": name, "attributes": event}));
        }
        let mut span = json!({
            "traceId": trace,
            "spanId": hash(&id, 8),
            "name": op.capability.as_str(),
            "kind": 1,
            "startTimeUnixNano": start.unwrap_or_else(|| "0".into()),
            "endTimeUnixNano": end.unwrap_or_else(|| "0".into()),
            "attributes": attributes,
            "events": events,
            "status": status(op),
        });
        if let Some(parent) = op.parent {
            span["parentSpanId"] = json!(hash(&parent.to_string(), 8));
        }
        spans.push(span);
    }
    json!({"resourceSpans": [{
        "resource": {"attributes": [text("service.name", "swd"), text("sw.daemon", tree.daemon.to_string())]},
        "scopeSpans": [{
            "scope": {"name": "sw.journal", "version": Format::OtlpJson.revision()},
            "spans": spans,
        }],
    }]})
}

/// The export View's one row, refused `budget-exceeded` when it needs more than `bytes`.
pub fn row(tree: &Tree, format: Format, bytes: usize) -> Result<Value, Refusal> {
    let row = json!({
        "format": format.name(),
        "revision": format.revision(),
        "document": format.write(tree),
    });
    let size = row.to_string().len();
    if size > bytes {
        return Err(Refusal::new(
            Code::BudgetExceeded,
            Reason::new("SW_EXPORT_BUDGET"),
            format!(
                "the {} export of {} is {size} bytes, past the budget of {bytes}",
                format.name(),
                tree.root().map_or_else(String::new, |r| r.id.to_string())
            ),
        )
        .with_hint("Read sw://views/export?operation=<op_ID>&format=atif&bytes=1048576, the most an export takes, or sw://views/resume?operation=<op_ID> for the summary."));
    }
    Ok(row)
}
