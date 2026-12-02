//! The resume View (agents.md, "Resume without replaying the conversation";
//! `fixtures/view-resume.json`): folded from a composite Operation's log at its authority,
//! what a fresh session or client reads instead of the conversation. The objective from the
//! root Intent, the completed children with their result references, the active ones with
//! their authorities and last cursors, the open decisions and missing evidence, the evidence
//! references, the pinned tuple, and the agents' notes, shown apart and never authoritative.
//! It holds no credentials. A reader rechecks Decisions and mutable Generations before it
//! acts on it: stored intent is not permission.
//!
//! The readings picked where the plan is open, as Go's are:
//!
//! - The View carries its record as its one row.
//! - The objective's text is the capability's summary with its arguments; its revision is 1,
//!   since nothing here rewrites an Operation's arguments but a steer, which is a step of
//!   its own.
//! - A child is completed once it settled and active otherwise; one not dispatched yet is
//!   active with state `pending` and no Operation.
//! - Open lists the waits on a person, an ask or an interaction, of the root and its
//!   children, and each failed child's error as missing evidence.
//! - The budget is the agent budget, 8 KiB at most. The objective, the active and open work
//!   and the pinned tuple never shrink; when the rest does not fit, the oldest notes, then
//!   the oldest evidence, then the oldest completed steps are left out, and the omissions
//!   count them. The operation View still has them.
//! - Loaded capabilities are not recorded by this build, so the list is empty.

use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};

use crate::cursor::Cursor;
use crate::entry::Body;
use crate::error::{Code, Refusal};
use crate::evidence::EvidenceRef;
use crate::fold::{Budget, Coverage, CoverageStatus, Freshness, Omissions, ViewPage};
use crate::generation::Generations;
use crate::id::OperationId;
use crate::kernel::{Core, ViewRequest};
use crate::operation::Operation;
use crate::principal::Principal;
use crate::reason;
use crate::state::TerminalKind;

/// The resume View's name.
pub const VIEW: &str = "resume";

/// The resume View's one row.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Resume {
    pub operation: OperationId,
    pub pinned: Generations,
    pub objective: Objective,
    pub completed: Vec<Step>,
    pub active: Vec<Step>,
    pub open: Vec<Open>,
    pub evidence: Vec<EvidenceRef>,
    pub loaded_capabilities: Vec<Value>,
    pub notes: Vec<NoteRow>,
}

/// The root Intent: what was asked, its revision and its key.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Objective {
    pub text: String,
    pub revision: u32,
    pub intent_key: String,
    pub capability: String,
    pub arguments: Value,
}

/// Where a child stands: settled, or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepAt {
    /// Not dispatched yet: no Operation.
    Pending,
    /// Dispatched and not settled.
    Live,
    /// Settled, however it ended.
    Settled,
}

/// One child: completed with its result reference, or active with its authority, state and
/// last cursor.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    pub key: String,
    pub operation: Option<OperationId>,
    pub capability: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_cursor: Option<Cursor>,
}

/// One open decision, or a missing piece of evidence.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Open {
    pub kind: &'static str,
    pub operation: OperationId,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
}

/// One agent note, never authoritative.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NoteRow {
    pub at: Timestamp,
    pub by: Principal,
    pub text: String,
    pub revision: u32,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a fixed field of the wire form
    pub authoritative: bool,
}

/// The state a record shows on the wire.
fn state_of(record: &Operation) -> String {
    record.state.as_str().to_owned()
}

/// What `record` waits on from a person, and its error when it failed.
fn open_of(record: &Operation) -> Vec<Open> {
    let mut out = Vec::new();
    if let Some(waiting) = &record.waiting {
        if let Some(interaction) = record.interaction.as_ref().filter(|i| i.open()) {
            out.push(Open {
                kind: "interaction",
                operation: record.id,
                summary: interaction.raised.purpose.clone(),
                attempt: Some(format!("attempt-{}", interaction.attempt.get())),
                decision: None,
            });
        } else if waiting.ask.is_some() {
            let attempt = waiting.subjects.iter().find_map(|s| match &s.subject {
                crate::state::WaitSubject::Attempt(_, n) if !s.satisfied => {
                    Some(format!("attempt-{}", n.get()))
                }
                crate::state::WaitSubject::Attempt(_, _)
                | crate::state::WaitSubject::OperationSettled(_)
                | crate::state::WaitSubject::OperationRead(_)
                | crate::state::WaitSubject::OperationTrigger(_)
                | crate::state::WaitSubject::LeaseReleased(_)
                | crate::state::WaitSubject::LeaseFenced(_)
                | crate::state::WaitSubject::Time(_)
                | crate::state::WaitSubject::DaemonReachable(_)
                | crate::state::WaitSubject::ResourceReleased(_)
                | crate::state::WaitSubject::External(_) => None,
            });
            out.push(Open {
                kind: "ask",
                operation: record.id,
                summary: format!("{} waits on a person's answer", record.capability),
                attempt,
                decision: record.decisions.first().map(ToString::to_string),
            });
        }
    }
    if let Some(error) = record
        .result
        .as_ref()
        .filter(|r| r.state == TerminalKind::Failed)
        .and_then(|r| r.error.as_ref())
    {
        out.push(Open {
            kind: "missing_evidence",
            operation: record.id,
            summary: format!("{} failed: {}", record.capability, error.message),
            attempt: None,
            decision: None,
        });
    }
    out
}

/// The evidence `record`'s result references: the document a capability that keeps
/// evidence retained first.
pub(crate) fn evidence_of(core: &Core, record: &Operation) -> Vec<EvidenceRef> {
    let keeps = core
        .registry
        .get(&record.capability)
        .is_some_and(|d| d.evidence);
    record
        .result
        .as_ref()
        .filter(|r| keeps && r.state == TerminalKind::Succeeded)
        .and_then(|r| r.artifacts.first())
        .map(|a| EvidenceRef {
            reference: a.reference,
            operation: record.id,
            selector: String::new(),
            content: a.content,
        })
        .into_iter()
        .collect()
}

/// The resume View's record of `id`, before it is fitted to a budget.
pub(crate) fn record(core: &Core, id: OperationId) -> Result<Resume, Refusal> {
    let root = core.operation_of(id).ok_or_else(|| {
        Refusal::new(
            Code::Failed,
            reason::SW_OPERATION_UNKNOWN,
            format!("no Operation {id} in this log"),
        )
        .with_hint("Name the op_ ID a tool result names; the generations View lists the Operations in flight.")
    })?;
    let summary = core
        .registry
        .get(&root.capability)
        .map(|d| d.describe.summary.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| root.capability.to_string());
    let mut resume = Resume {
        operation: id,
        pinned: root.pinned.clone(),
        objective: Objective {
            text: format!("{summary} {}", root.arguments).trim().to_owned(),
            revision: 1,
            intent_key: root.key.to_string(),
            capability: root.capability.to_string(),
            arguments: root.arguments.clone(),
        },
        completed: Vec::new(),
        active: Vec::new(),
        open: open_of(root),
        evidence: evidence_of(core, root),
        loaded_capabilities: Vec::new(),
        notes: Vec::new(),
    };
    for child in &root.children {
        let record = child.id.and_then(|c| core.operation_of(c));
        let at = match record {
            None => StepAt::Pending,
            Some(r) if r.settled() => StepAt::Settled,
            Some(_) => StepAt::Live,
        };
        let mut step = Step {
            key: child.key.to_string(),
            operation: child.id,
            capability: child.capability.to_string(),
            state: "pending".into(),
            result_ref: None,
            authority: None,
            last_cursor: None,
        };
        if let Some(record) = record {
            step.state = state_of(record);
            resume.open.extend(open_of(record));
            let refs = evidence_of(core, record);
            step.result_ref = refs.first().map(|r| r.reference.to_string());
            resume.evidence.extend(refs);
        }
        match at {
            StepAt::Settled => resume.completed.push(step),
            StepAt::Pending | StepAt::Live => {
                step.authority =
                    Some(json!({"daemon": core.daemon.to_string(), "epoch": core.epoch.get()}));
                step.last_cursor = record.map(|r| Cursor {
                    authority: core.daemon,
                    epoch: core.epoch,
                    seq: r.last.seq,
                });
                resume.active.push(step);
            }
        }
    }
    let mut revision = 0;
    for entry in core.journal_of(id) {
        if let Body::Note(note) = &entry.body {
            revision += 1;
            resume.notes.push(NoteRow {
                at: entry.at,
                by: note.by.clone(),
                text: note.text.clone(),
                revision: note.revision.unwrap_or(revision),
                authoritative: false,
            });
        }
    }
    Ok(resume)
}

/// What fitting left out: how many of each part, oldest first.
#[derive(Debug, Default)]
struct Cut {
    notes: usize,
    evidence: usize,
    completed: usize,
    rows: usize,
    bytes: usize,
}

fn size(value: &impl Serialize) -> Result<usize, Refusal> {
    let text = serde_json::to_string(value)
        .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
    sw_digest::canonical_len(&text)
        .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))
}

/// Leaves out the oldest notes, then the oldest evidence, then the oldest completed steps,
/// until the record fits `bytes`.
fn fit(resume: &mut Resume, bytes: usize) -> Result<Cut, Refusal> {
    let mut cut = Cut::default();
    while size(resume)? > bytes {
        let dropped = if !resume.notes.is_empty() {
            cut.notes += 1;
            size(&resume.notes.remove(0))?
        } else if !resume.evidence.is_empty() {
            cut.evidence += 1;
            size(&resume.evidence.remove(0))?
        } else if !resume.completed.is_empty() {
            cut.completed += 1;
            size(&resume.completed.remove(0))?
        } else {
            return Err(Refusal::new(
                Code::BudgetExceeded,
                reason::SW_VIEW_BUDGET,
                format!(
                    "the resume View of {}'s objective, active and open work need more than {bytes} bytes",
                    resume.operation
                ),
            ));
        };
        cut.rows += 1;
        cut.bytes += dropped;
    }
    Ok(cut)
}

/// The resume View's page of `request.operation`, within the agent budget.
pub(crate) fn page(core: &Core, request: &ViewRequest) -> Result<ViewPage, Refusal> {
    let id = request.operation.ok_or_else(|| {
        Refusal::new(
            Code::Failed,
            reason::SW_OPERATION_UNKNOWN,
            "the resume View takes operation=<op_ID>",
        )
    })?;
    if !core
        .operation_of(id)
        .is_some_and(|r| r.context == request.context)
    {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_OPERATION_UNKNOWN,
            format!("no Operation {id}"),
        ));
    }
    let packet = Budget::PACKET.bytes.unwrap_or(8 << 10);
    let bytes = request.budget.bytes.map_or(packet, |b| b.min(packet));
    let mut resume = record(core, id)?;
    let cut = fit(&mut resume, bytes)?;
    let mut parts = Vec::new();
    for (count, name) in [
        (cut.notes, "notes"),
        (cut.evidence, "evidence"),
        (cut.completed, "completed steps"),
    ] {
        if count > 0 {
            parts.push(format!("{count} oldest {name}"));
        }
    }
    let row = serde_json::to_value(&resume)
        .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
    let fold = sw_digest::digest::<sw_digest::Fold>(
        &json!({"view": VIEW, "fold": "kernel.v1"}).to_string(),
    )
    .map_err(|e| Refusal::new(Code::Failed, reason::SW_VIEW_UNKNOWN, e.to_string()))?;
    let at = core.operation_of(id).map_or_else(
        || crate::kernel::cursor(core),
        |r| Cursor {
            authority: core.daemon,
            epoch: core.epoch,
            seq: r.last.seq,
        },
    );
    Ok(ViewPage {
        view: VIEW.into(),
        fold,
        cursor: at,
        budget: Budget {
            rows: None,
            bytes: Some(bytes),
        },
        rows: vec![row],
        coverage: vec![Coverage {
            source: core.daemon.to_string(),
            status: CoverageStatus::Checked,
            freshness: Freshness::Current,
            complete: true,
            observed_at: None,
            received_at: None,
            detail: None,
        }],
        omissions: Omissions {
            rows: cut.rows,
            bytes: cut.bytes,
            continuation: None,
            detail: (!parts.is_empty()).then(|| {
                format!(
                    "Left out to fit the budget: {}. The operation View has them.",
                    parts.join(", ")
                )
            }),
        },
        skipped: Vec::new(),
        scope: None,
        current: None,
        contradictions: Vec::new(),
        evidence: resume.evidence.clone(),
        arguments: Some(json!({"operation": id.to_string()})),
    })
}
