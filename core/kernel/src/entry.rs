//! Journal entries (kernel.md, Operation; fixtures decisions 5 and 29). An entry is a
//! header (`seq`, `operation`, `kind`, `at`) and one kind's payload, whose members sit beside
//! the header on the wire. An entry carries at most 4 KiB of payload; larger data is an
//! artifact reference.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use sw_digest::{Digest, Payload};

use crate::attempt::{RestartCount, RestartLimit};
use crate::context::ContextId;
use crate::cursor::Seq;
use crate::error::Code;
use crate::generation::Generations;
use crate::id::{DecisionId, EvidenceId, LeaseId, OperationId};
use crate::principal::{CapabilityName, Delegation, IntentKey, Principal};
use crate::reason::{self, Persistence, Reason};
use crate::state::{EffectClass, Reply, Retention, TerminalKind, WaitPolicy, WaitSubject};
use crate::wire;

mod result;

/// The most payload one entry carries by default.
pub const MAX_PAYLOAD: usize = 4 << 10;

/// An entry's `at` to the millisecond, as the journal records it (fixtures decision 29).
pub(crate) fn to_millisecond(at: Timestamp) -> Timestamp {
    Timestamp::from_millisecond(at.as_millisecond()).unwrap_or(at)
}

/// An entry's `at` as the journal writes it: RFC 3339 in UTC with three fractional digits.
pub(crate) fn print_at(at: Timestamp) -> String {
    jiff::fmt::temporal::DateTimePrinter::new()
        .precision(Some(3))
        .timestamp_to_string(&to_millisecond(at))
}

/// The ten entry kinds, in the order an Operation's journal writes them: accepted, intent,
/// admitted inputs, effect begun, receipt, result, published, settled; then the note and
/// resnapshot kinds, which may appear anywhere after acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Accepted,
    Intent,
    Admitted,
    EffectBegun,
    Receipt,
    Result,
    Published,
    Settled,
    Note,
    Resnapshot,
}

impl EntryKind {
    pub const ALL: [EntryKind; 10] = [
        EntryKind::Accepted,
        EntryKind::Intent,
        EntryKind::Admitted,
        EntryKind::EffectBegun,
        EntryKind::Receipt,
        EntryKind::Result,
        EntryKind::Published,
        EntryKind::Settled,
        EntryKind::Note,
        EntryKind::Resnapshot,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EntryKind::Accepted => "accepted",
            EntryKind::Intent => "intent",
            EntryKind::Admitted => "admitted",
            EntryKind::EffectBegun => "effect_begun",
            EntryKind::Receipt => "receipt",
            EntryKind::Result => "result",
            EntryKind::Published => "published",
            EntryKind::Settled => "settled",
            EntryKind::Note => "note",
            EntryKind::Resnapshot => "resnapshot",
        }
    }
}

impl fmt::Display for EntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EntryKind {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        EntryKind::ALL
            .into_iter()
            .find(|kind| kind.as_str() == text)
            .ok_or(())
    }
}

/// A retained artifact: larger data an entry names instead of carrying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    #[serde(rename = "ref")]
    pub reference: EvidenceId,
    #[serde(with = "wire::digest")]
    pub content: Digest<Payload>,
    pub bytes: u64,
}

/// `accepted`: what the acceptance transaction binds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    pub decision: DecisionId,
    /// Empty when the Decision asked: the tuple is pinned when the answer arrives.
    #[serde(default, skip_serializing_if = "Generations::is_empty")]
    pub pinned: Generations,
    pub principal: Principal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Delegation>,
    pub key: IntentKey,
    pub capability: CapabilityName,
    #[serde(with = "wire::digest")]
    pub payload_digest: Digest<Payload>,
    /// The Context this Operation runs in; omitted on the wire for `"default"`.
    #[serde(default, skip_serializing_if = "ContextId::is_default")]
    pub context: ContextId,
    /// Optional journal cursor of the event that triggered this Operation (causal lineage).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause_cursor: Option<crate::cursor::Cursor>,
    /// Number of causal hops from the originating human/root Intent (`<= 2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hops: Option<u8>,
    /// Unfenced ancestor Leases borrowed by this child Operation (kept distinct from owned `leases`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub borrowed_leases: Vec<LeaseId>,
}

/// `intent`: the Intent, recorded before any effect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentRecorded {
    pub effect: EffectClass,
    pub arguments: Value,
    /// The parent Operation; null for a root request.
    pub parent: Option<OperationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leases: Vec<LeaseId>,
    /// Written only when the capability lowers the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_limit: Option<RestartLimit>,
    #[serde(default, skip_serializing_if = "Retention::is_full")]
    pub retention: Retention,
    /// A child that survives its parent's abort.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    // ast-grep-ignore: no-new-state-flag -- ok(flag): fixed when the intent is recorded
    pub background: bool,
    /// A recurring capability's schedule: its interval, jitter, shorter interval while
    /// failing and source budget key, as the capability declared them at acceptance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<crate::schedule::Schedule>,
    /// The owner Operation this one acts under (ownership design, decision 1): set when its
    /// Leases were taken with acceptance and one of them is a sub-Lease under an owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<OperationId>,
}

/// Where a steer or queue was applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Applied {
    Boundary,
    Idle,
}

/// A child a composite records before it sends it, and again once it is accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildRef {
    pub key: IntentKey,
    pub capability: CapabilityName,
    /// Null until dispatched.
    pub id: Option<OperationId>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    // ast-grep-ignore: no-new-state-flag -- ok(flag): fixed when the child is recorded
    pub background: bool,
    /// The authority a remote child runs at; `id` is then the proxy record that carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<crate::id::DaemonId>,
}

/// `admitted`: an Intent or event admitted into an Operation, or a step its own worker
/// records.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "intent", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Admitted {
    Cancel {
        key: IntentKey,
    },
    Steer {
        key: IntentKey,
        arguments: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        applied: Option<Applied>,
    },
    Queue {
        key: IntentKey,
        arguments: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        applied: Option<Applied>,
    },
    /// A reply to an ask: once the reply allows, the tuple and Leases the pipeline pinned
    /// and acquired when it resumed from Pin. An answer to an interaction names only its
    /// key and subject: its one-time code is never recorded.
    Answer {
        key: IntentKey,
        subject: WaitSubject,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply: Option<Reply>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pinned: Option<Box<Generations>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        leases: Vec<LeaseId>,
        /// Unfenced ancestor Leases borrowed when resuming from an ask.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        borrowed_leases: Vec<LeaseId>,
        /// The owner the Leases were taken under, when one of them is a sub-Lease.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<OperationId>,
    },
    Undo {
        key: IntentKey,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compensation: Option<OperationId>,
    },
    Abandon {
        key: IntentKey,
        consequence: String,
    },
    GiveWay {
        key: IntentKey,
    },
    /// Whatever happened to a subject: it wakes a waiter on it. `failed` marks a subject
    /// that settled as a failure, which wakes a `fail_fast` wait.
    Event {
        subject: WaitSubject,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        failed: bool,
    },
    /// The worker reached a wait. `until` is the earliest time subject, for display.
    Wait {
        #[serde(with = "wait_subjects")]
        subjects: Vec<WaitSubject>,
        policy: WaitPolicy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<Timestamp>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ask: Option<Value>,
        /// The interaction a handler raised, which the attempt subject answers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interaction: Option<crate::interaction::Interaction>,
        /// The open attempt's deadline: when an unanswered interaction fails.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<Timestamp>,
        /// Why the handler waits on its first subject, such as a requirement that is not
        /// ready.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        purpose: Option<String>,
    },
    Progress {
        stage: String,
        completed: u32,
        total: u32,
    },
    Child {
        child: ChildRef,
    },
    /// The Leases an Operation took once a held Lease it waited on was released.
    Acquire {
        leases: Vec<LeaseId>,
        /// Unfenced ancestor Leases borrowed once the wait woke.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        borrowed_leases: Vec<LeaseId>,
        /// The owner the Leases were taken under, when one of them is a sub-Lease.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<OperationId>,
    },
    /// A person's resolution of an owned Operation that ended unknown, recorded on the owner
    /// (crate::owner): the action, the evidence it rests on and who gave it.
    Resolve {
        key: IntentKey,
        resolution: crate::owner::Resolution,
        evidence: String,
        author: Principal,
        /// The unknown Operation it resolves.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation: Option<OperationId>,
    },
    /// A person's resolution reopened this Operation, which had ended unknown, recorded in
    /// the transaction that records the resolution on its owner (crate::owner): it takes
    /// its sub-Lease again, then asks its provider again or runs again under its attempt.
    Reopen {
        resolution: crate::owner::Resolution,
        owner: OperationId,
    },
    /// A person's establishment of a restored daemon's exclusive ownership, recorded on its
    /// transfer (crate::restore): the evidence that the old owner is stopped and who gave it.
    Establish {
        key: IntentKey,
        evidence: String,
        author: Principal,
    },
    /// A kernel-owned Operation re-pinned to the Generations of a new epoch, so a change
    /// to the kernel's own schemas never pins the fleet.
    Repin {
        epoch: crate::cursor::Epoch,
        pinned: Box<Generations>,
    },
    /// A composite's scheduling resumed after a process or worker loss: `restart` counts
    /// the resumes, as an effect's `effect_begun` does. A composite runs no effect while it
    /// waits on its children, so this entry is where its loss is counted.
    Resume {
        restart: RestartCount,
    },
    /// A recurring Operation's wait for its next read: the instant it reads at, why it reads
    /// then, and how far an empty source budget pushed the read past its schedule. It waits
    /// on `time:<at>` and on `operation:<id>:trigger`, whichever comes first.
    NextRead {
        at: Timestamp,
        cause: crate::schedule::ReadCause,
        #[serde(default, skip_serializing_if = "is_zero")]
        delayed_seconds: u32,
    },
    /// A trigger delivered to a recurring Operation: it satisfies the trigger subject, so
    /// the next read runs now. Only the read decides what changed. A trigger a client sent
    /// carries its key, so the same key delivered again is the same trigger; one the
    /// kernel raised because an Operation that fixes the read settled carries none.
    Trigger {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<IntentKey>,
        subject: WaitSubject,
    },
    /// A delegated run's read of a View or of evidence, recorded on the grant that delegated
    /// to it (agents.md, "Waiting, recovery and caching"): the View, the digest of the read's
    /// arguments, the bytes the run was answered and the log cursor it was read at, so an
    /// export counts what the run read.
    Read {
        view: String,
        #[serde(with = "wire::digest")]
        arguments_digest: Digest<Payload>,
        bytes: u64,
        cursor: crate::cursor::Cursor,
    },
    /// A capability a delegated run registered for itself (fixtures decision 24), recorded on
    /// the grant that delegated to it: it lives in the run's own registry Generation while
    /// the grant holds, and goes with it.
    Register {
        run: Principal,
        manifest: crate::delegation::RunManifest,
    },
    /// A writer's step committed to a workspace (S4; fixture
    /// `operation-workspace-leases.json`): the Generation it moved the workspace to, the
    /// paths it touched, at most [`crate::workspace::MAX_TOUCHED`] of them with the count,
    /// and the shadow snapshot of them retained as an artifact.
    Step {
        key: String,
        workspace: String,
        generation: u64,
        touched: Vec<String>,
        touched_count: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot: Option<crate::workspace::SnapshotRef>,
    },
    /// What a proxy record ran (crate::proxy): the Operation the audience admitted under it,
    /// recorded on the issuer's record and on the audience's.
    Proxied {
        key: IntentKey,
        proxied: crate::proxy::ProxiedRef,
    },
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// A wait's subjects as the fixtures journal them (decision 18): each an object naming the
/// subject, unsatisfied when written, with an optional purpose. A wait entry is written once,
/// so `satisfied` is always false in it; the record shows what happened since.
mod wait_subjects {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Subject {
        subject: WaitSubject,
        #[serde(default)]
        satisfied: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        purpose: Option<String>,
    }

    pub(super) fn serialize<S: Serializer>(
        subjects: &[WaitSubject],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.collect_seq(subjects.iter().map(|subject| Subject {
            subject: subject.clone(),
            satisfied: false,
            purpose: None,
        }))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<WaitSubject>, D::Error> {
        Ok(Vec::<Subject>::deserialize(d)?
            .into_iter()
            .map(|s| s.subject)
            .collect())
    }
}

impl Admitted {
    /// The `intent` member's spelling.
    pub fn intent(&self) -> &'static str {
        match self {
            Admitted::Cancel { .. } => "cancel",
            Admitted::Steer { .. } => "steer",
            Admitted::Queue { .. } => "queue",
            Admitted::Answer { .. } => "answer",
            Admitted::Undo { .. } => "undo",
            Admitted::Abandon { .. } => "abandon",
            Admitted::GiveWay { .. } => "give-way",
            Admitted::Event { .. } => "event",
            Admitted::Wait { .. } => "wait",
            Admitted::Progress { .. } => "progress",
            Admitted::Child { .. } => "child",
            Admitted::Acquire { .. } => "acquire",
            Admitted::Repin { .. } => "repin",
            Admitted::Resume { .. } => "resume",
            Admitted::NextRead { .. } => "next-read",
            Admitted::Trigger { .. } => "trigger",
            Admitted::Read { .. } => "read",
            Admitted::Register { .. } => "register",
            Admitted::Step { .. } => "step",
            Admitted::Proxied { .. } => "proxied",
            Admitted::Resolve { .. } => "resolve",
            Admitted::Establish { .. } => "establish",
            Admitted::Reopen { .. } => "reopen",
        }
    }

    /// The subject this entry satisfies, if it wakes a waiter.
    pub fn satisfies(&self) -> Option<&WaitSubject> {
        if let Admitted::Event { subject, .. }
        | Admitted::Answer { subject, .. }
        | Admitted::Trigger { subject, .. } = self
        {
            Some(subject)
        } else {
            None
        }
    }
}

/// `effect_begun`: a worker began the effect. `restart` counts the resumes before it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectBegun {
    pub provider: String,
    pub worker: String,
    pub restart: RestartCount,
}

/// `receipt`: the provider's native answer, as evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRecorded {
    pub provider: String,
    pub native: Value,
    /// A reconciliation's answer: every reconcile appends a receipt, even when nothing
    /// completed, so the journal shows why recovery acted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<DispositionKind>,
    /// What the reconciliation asked about and what its answer rests on; every receipt with
    /// a `disposition` has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<ObservedAttempt>,
}

impl ReceiptRecorded {
    /// Whether this receipt records an absence the journal itself proves: disposition
    /// `absent` with the provider revision it rests on.
    pub fn proves_absence(&self) -> bool {
        self.disposition == Some(DispositionKind::Absent)
            && self
                .observation
                .as_ref()
                .is_some_and(|o| o.revision.as_deref().is_some_and(|r| !r.trim().is_empty()))
    }
}

/// What a reconciliation observed about an attempt (ownership design, decision 2): which
/// run and fence the provider was asked about, the revision an absence rests on, and how
/// long a pending answer may keep the Operation waiting. The provider and its native answer
/// are the receipt's own members, and the instant is the entry's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedAttempt {
    /// The run the provider was asked about.
    pub restart: RestartCount,
    /// The fence the lookup presented, as the Lease table stores it.
    pub fence: u64,
    /// The provider revision that proves an absence: only an `absent` receipt carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// For `pending`: when the recovery budget runs out. The first pending answer sets it
    /// from the capability's budget, and every later one carries it unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_ends: Option<Timestamp>,
    /// For `absent`: what the revision rests on, the provider's record of attempts or the
    /// state of a target whose action converges (finding F40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<crate::effect::AbsenceBasis>,
    /// For `pending`: what an authoritative provider answered when the kernel read it as
    /// pending (ownership design, decision 3). None when the provider answered pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_as_pending: Option<ReadAsPending>,
}

pub(crate) use sw_kernel_types::{DispositionKind, ReadAsPending};

/// A failure's error in a result entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultError {
    pub code: Code,
    pub reason: Reason,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<String>,
    /// Whether the reason holds until the call changes, recorded on a recurring read's
    /// failure so that the record ends the Operation rather than reading again
    /// (crate::schedule). Absent is transient, as every failure recorded before it was.
    #[serde(default, skip_serializing_if = "Persistence::is_transient")]
    pub persistence: Persistence,
}

/// The last journal entry before a failure's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryRef {
    pub seq: Seq,
    pub kind: EntryKind,
}

/// `result`: the result, written before anyone is told, with the terminal state Settle
/// marks. The capability's output members sit beside `state` (`machine` for a machine
/// start), so this payload is open: every member it does not name is output. Custom
/// serialization in `entry/result.rs` keeps colliding output keys from overwriting the
/// envelope fields.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultRecorded {
    pub state: TerminalKind,
    pub summary: String,
    pub artifacts: Vec<ArtifactRef>,
    pub error: Option<ResultError>,
    pub last_entry: Option<EntryRef>,
    /// A checkpoint's seal (crate::checkpoint): the resource it covers, the journal cursor
    /// its capture began at and the capture's identity, written in the transaction that
    /// records its success. Only a capability that declares `checkpoint` writes one.
    pub sealed: Option<crate::checkpoint::Seal>,
    /// Artifact retaining the full spilled capability output object when `output` was moved
    /// out-of-line to fit `MAX_PAYLOAD`, so composite hydration resolves it structurally.
    pub output_artifact: Option<EvidenceId>,
    /// Artifact retaining the full un-truncated diagnostic payload when `Body::Result` was
    /// shrunk to fit `MAX_PAYLOAD`, so hydration skips it structurally.
    pub diagnostic_artifact: Option<EvidenceId>,
    pub output: Map<String, Value>,
}

impl ResultRecorded {
    /// Whether the effect's outcome is unknown, so the resource stays held: the result is
    /// `outcome_unknown`, or `faulted` because an authoritative provider broke its promise
    /// to answer (code `outcome-unknown`, `SW_PROVIDER_CLASS_BROKEN`).
    pub fn outcome_unknown(&self) -> bool {
        match self.state {
            TerminalKind::OutcomeUnknown => true,
            TerminalKind::Faulted => self
                .error
                .as_ref()
                .is_some_and(|e| e.code == Code::OutcomeUnknown),
            TerminalKind::Succeeded | TerminalKind::Failed | TerminalKind::Cancelled => false,
        }
    }
}

/// `published`: the Views the result was folded into.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Published {
    pub views: Vec<String>,
}

/// `settled`: the Leases released and the resource Generation the effect left.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settled {
    pub leases_released: Vec<LeaseId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_generation: Option<u64>,
}

/// `note`: an agent's note, shown apart from verified entries and never authoritative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    pub by: Principal,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<IntentKey>,
    /// The note's place among the Operation's notes, from 1: it was written against the
    /// notes before it, so no concurrent note overwrites another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u32>,
}

/// The range of one Operation's entries a resnapshot replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replaced {
    pub from: Seq,
    pub through: Seq,
    pub entries: u64,
}

/// A compacted `latest_only` Operation's retained block as it stood.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedBase {
    pub runs: u64,
    pub changes: u64,
    /// The result entry holding the previous distinct read, which compaction keeps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Seq>,
}

/// `resnapshot`: a point a reader takes a bounded snapshot from instead of following the
/// entries, and the base the folds start from in place of the entries it replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<Replaced>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained: Option<RetainedBase>,
    #[serde(default)]
    pub restarts: RestartCount,
}

/// One kind's payload.
#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    Accepted(Box<Accepted>),
    Intent(IntentRecorded),
    Admitted(Admitted),
    EffectBegun(EffectBegun),
    Receipt(ReceiptRecorded),
    Result(ResultRecorded),
    Published(Published),
    Settled(Settled),
    Note(Note),
    Resnapshot(Resnapshot),
}

impl Body {
    pub fn kind(&self) -> EntryKind {
        match self {
            Body::Accepted(_) => EntryKind::Accepted,
            Body::Intent(_) => EntryKind::Intent,
            Body::Admitted(_) => EntryKind::Admitted,
            Body::EffectBegun(_) => EntryKind::EffectBegun,
            Body::Receipt(_) => EntryKind::Receipt,
            Body::Result(_) => EntryKind::Result,
            Body::Published(_) => EntryKind::Published,
            Body::Settled(_) => EntryKind::Settled,
            Body::Note(_) => EntryKind::Note,
            Body::Resnapshot(_) => EntryKind::Resnapshot,
        }
    }

    /// The payload's members as one JSON object.
    fn to_members(&self) -> Result<Map<String, Value>, serde_json::Error> {
        let value = match self {
            Body::Accepted(p) => serde_json::to_value(p),
            Body::Intent(p) => serde_json::to_value(p),
            Body::Admitted(p) => serde_json::to_value(p),
            Body::EffectBegun(p) => serde_json::to_value(p),
            Body::Receipt(p) => serde_json::to_value(p),
            Body::Result(p) => serde_json::to_value(p),
            Body::Published(p) => serde_json::to_value(p),
            Body::Settled(p) => serde_json::to_value(p),
            Body::Note(p) => serde_json::to_value(p),
            Body::Resnapshot(p) => serde_json::to_value(p),
        }?;
        match value {
            Value::Object(members) => Ok(members),
            other @ (Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_)) => Err(serde::ser::Error::custom(format!(
                "a payload is an object, not {other}"
            ))),
        }
    }

    /// The payload of `kind` from its members. A member the kind does not define is
    /// refused, except in a result, whose open members are the capability's output.
    fn from_members(kind: EntryKind, members: Map<String, Value>) -> Result<Self, String> {
        let value = Value::Object(members);
        let body = match kind {
            EntryKind::Accepted => serde_json::from_value(value).map(Body::Accepted),
            EntryKind::Intent => serde_json::from_value(value).map(Body::Intent),
            EntryKind::Admitted => serde_json::from_value(value).map(Body::Admitted),
            EntryKind::EffectBegun => serde_json::from_value(value).map(Body::EffectBegun),
            EntryKind::Receipt => serde_json::from_value(value).map(Body::Receipt),
            EntryKind::Result => serde_json::from_value(value).map(Body::Result),
            EntryKind::Published => serde_json::from_value(value).map(Body::Published),
            EntryKind::Settled => serde_json::from_value(value).map(Body::Settled),
            EntryKind::Note => serde_json::from_value(value).map(Body::Note),
            EntryKind::Resnapshot => serde_json::from_value(value).map(Body::Resnapshot),
        };
        body.map_err(|e| e.to_string())
    }
}

/// One journal entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub seq: Seq,
    pub operation: OperationId,
    pub at: Timestamp,
    pub body: Body,
}

impl Entry {
    pub fn kind(&self) -> EntryKind {
        self.body.kind()
    }

    /// The entry as one flat JSON object, as the journal fixture writes it.
    pub fn to_json(&self) -> Result<Value, serde_json::Error> {
        let mut members = Map::new();
        members.insert("seq".into(), self.seq.get().into());
        members.insert("operation".into(), self.operation.to_string().into());
        members.insert("kind".into(), self.kind().as_str().into());
        members.insert("at".into(), print_at(self.at).into());
        for (name, value) in self.body.to_members()? {
            members.insert(name, value);
        }
        Ok(Value::Object(members))
    }

    /// An entry from its flat JSON form. An entry of a kind this build does not know, or a
    /// payload it cannot read, is [`Unreadable`], never misread.
    pub fn from_json(value: Value) -> Result<Entry, Unreadable> {
        let Value::Object(mut members) = value else {
            return Err(Unreadable::header("an entry is a JSON object"));
        };
        let seq = members
            .remove("seq")
            .and_then(|v| v.as_u64())
            .map(Seq::new)
            .ok_or_else(|| Unreadable::header("no seq"))?;
        let operation: OperationId = members
            .remove("operation")
            .and_then(|v| v.as_str().and_then(|s| s.parse().ok()))
            .ok_or_else(|| Unreadable::header("no operation"))?;
        let kind = members
            .remove("kind")
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(|| Unreadable::header("no kind"))?;
        let at: Timestamp = members
            .remove("at")
            .and_then(|v| v.as_str().and_then(|s| s.parse().ok()))
            .ok_or_else(|| Unreadable::header("no at"))?;
        Entry::from_parts(seq, operation, &kind, at, members)
    }

    /// The entry as the log stores it: its header, and its payload members apart under
    /// `payload`, so a payload member never meets a header member of the same name, as an
    /// `admitted` entry's `at` meets the header's in the flat form. Replication ships it so.
    pub fn to_row(&self) -> Result<Value, serde_json::Error> {
        let mut members = Map::new();
        members.insert("seq".into(), self.seq.get().into());
        members.insert("operation".into(), self.operation.to_string().into());
        members.insert("kind".into(), self.kind().as_str().into());
        members.insert("at".into(), print_at(self.at).into());
        members.insert("payload".into(), Value::Object(self.body.to_members()?));
        Ok(Value::Object(members))
    }

    /// An entry from the form [`Entry::to_row`] writes. An entry of a kind this build does
    /// not know, or a payload it cannot read, is [`Unreadable`], never misread.
    pub fn from_row(value: Value) -> Result<Entry, Unreadable> {
        let Value::Object(mut members) = value else {
            return Err(Unreadable::header("an entry is a JSON object"));
        };
        let Some(Value::Object(payload)) = members.remove("payload") else {
            return Err(Unreadable::header("no payload"));
        };
        let mut header = members;
        let seq = header
            .remove("seq")
            .and_then(|v| v.as_u64())
            .map(Seq::new)
            .ok_or_else(|| Unreadable::header("no seq"))?;
        let operation: OperationId = header
            .remove("operation")
            .and_then(|v| v.as_str().and_then(|s| s.parse().ok()))
            .ok_or_else(|| Unreadable::header("no operation"))?;
        let kind = header
            .remove("kind")
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(|| Unreadable::header("no kind"))?;
        let at: Timestamp = header
            .remove("at")
            .and_then(|v| v.as_str().and_then(|s| s.parse().ok()))
            .ok_or_else(|| Unreadable::header("no at"))?;
        Entry::from_parts(seq, operation, &kind, at, payload)
    }

    /// An entry from its stored header and payload members.
    pub(crate) fn from_parts(
        seq: Seq,
        operation: OperationId,
        kind: &str,
        at: Timestamp,
        members: Map<String, Value>,
    ) -> Result<Entry, Unreadable> {
        let Ok(kind) = kind.parse::<EntryKind>() else {
            return Err(Unreadable {
                seq: Some(seq),
                operation: Some(operation),
                reason: reason::SW_ENTRY_UNKNOWN,
                detail: format!("entry kind {kind:?} is not one this build knows"),
            });
        };
        let body = Body::from_members(kind, members).map_err(|detail| Unreadable {
            seq: Some(seq),
            operation: Some(operation),
            reason: reason::SW_ENTRY_UNKNOWN,
            detail: format!("{kind} entry: {detail}"),
        })?;
        Ok(Entry {
            seq,
            operation,
            at,
            body,
        })
    }
}

impl Serialize for Entry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Entry::from_json(Value::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// An entry, or a whole Operation, this build cannot read. The Operation is refused with
/// `stale-generation`, and the log continues past it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}: {detail}")]
pub struct Unreadable {
    pub seq: Option<Seq>,
    pub operation: Option<OperationId>,
    pub reason: Reason,
    pub detail: String,
}

impl Unreadable {
    fn header(detail: &str) -> Self {
        Self {
            seq: None,
            operation: None,
            reason: reason::SW_ENTRY_UNKNOWN,
            detail: detail.to_owned(),
        }
    }
}

/// An entry not yet appended: its payload encoded once and checked against the limit.
#[derive(Debug, Clone)]
pub struct NewEntry {
    pub(crate) operation: OperationId,
    pub(crate) at: Timestamp,
    pub(crate) body: Body,
    pub(crate) payload: String,
}

/// A payload over the limit. Nothing is appended.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a {kind} entry's payload is {bytes} bytes, over the {MAX_PAYLOAD}-byte limit; larger data is an artifact reference"
)]
pub struct TooLarge {
    pub kind: EntryKind,
    pub bytes: usize,
}

impl NewEntry {
    pub fn new(operation: OperationId, at: Timestamp, body: Body) -> Result<Self, TooLarge> {
        let kind = body.kind();
        // A payload always encodes: every member is a string, number, list or object.
        let payload = body
            .to_members()
            .map(|m| Value::Object(m).to_string())
            .unwrap_or_default();
        if payload.len() > MAX_PAYLOAD {
            return Err(TooLarge {
                kind,
                bytes: payload.len(),
            });
        }
        Ok(Self {
            operation,
            at: to_millisecond(at),
            body,
            payload,
        })
    }

    pub fn kind(&self) -> EntryKind {
        self.body.kind()
    }

    pub fn operation(&self) -> OperationId {
        self.operation
    }

    /// The entry this becomes at `seq`.
    pub(crate) fn at_seq(&self, seq: Seq) -> Entry {
        Entry {
            seq,
            operation: self.operation,
            at: self.at,
            body: self.body.clone(),
        }
    }
}

/// Payloads with every optional member set, for the tests that check the catalogue lists
/// them.
#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;

    fn members(body: &Body) -> Vec<String> {
        body.to_members().unwrap().keys().cloned().collect()
    }

    pub(crate) fn full_payloads() -> Vec<(EntryKind, Vec<String>)> {
        full_bodies()
            .iter()
            .map(|b| (b.kind(), members(b)))
            .collect()
    }

    /// One body of every kind and every admitted Intent, each with every member it writes.
    pub(crate) fn full_bodies() -> Vec<Body> {
        let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        let lease: LeaseId = "ls_01JBQ8M7A9B1D3F5H7K9M1P3R5".parse().unwrap();
        let key = IntentKey::new("k").unwrap();
        let at: Timestamp = "2026-11-03T15:04:05Z".parse().unwrap();
        let digest = sw_digest::digest::<Payload>("{}").unwrap();
        let person: Principal = "example@mac".parse().unwrap();
        let subject = crate::state::WaitSubject::Time(at);
        let pinned = Generations {
            registry: Some(1),
            ..Generations::default()
        };
        let admitted = [
            Admitted::Cancel { key: key.clone() },
            Admitted::Steer {
                key: key.clone(),
                arguments: Value::Null,
                applied: Some(Applied::Boundary),
            },
            Admitted::Answer {
                key: key.clone(),
                subject: subject.clone(),
                reply: Some(Reply::Once),
                pinned: Some(Box::new(pinned.clone())),
                leases: vec![lease],
                borrowed_leases: vec![lease],
                owner: Some(op),
            },
            Admitted::Undo {
                key: key.clone(),
                compensation: Some(op),
            },
            Admitted::Abandon {
                key: key.clone(),
                consequence: "c".into(),
            },
            Admitted::Event {
                subject: subject.clone(),
                failed: true,
            },
            Admitted::Wait {
                subjects: vec![subject],
                policy: WaitPolicy::Any,
                until: Some(at),
                ask: Some(Value::Null),
                interaction: Some(crate::interaction::Interaction {
                    kind: crate::interaction::InteractionKind::CodeEntry,
                    subject: "s".into(),
                    account: Some("a".into()),
                    purpose: "p".into(),
                    attempt: crate::attempt::AttemptNo::FIRST,
                    place: crate::interaction::Place::App,
                    consumer: Some("c".into()),
                    secret_path: crate::interaction::SecretPath::RequestBodyOnce,
                    request: Some("r".into()),
                }),
                deadline: Some(at),
                purpose: Some("p".into()),
            },
            Admitted::Progress {
                stage: "s".into(),
                completed: 1,
                total: 2,
            },
            Admitted::Child {
                child: ChildRef {
                    key: key.clone(),
                    capability: CapabilityName::new("machine.start.v1").unwrap(),
                    id: Some(op),
                    background: true,
                    authority: Some("dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap()),
                },
            },
            Admitted::Acquire {
                leases: vec![lease],
                borrowed_leases: vec![lease],
                owner: None,
            },
            Admitted::Repin {
                epoch: crate::cursor::Epoch::FIRST,
                pinned: Box::new(Generations::default()),
            },
            Admitted::Resume {
                restart: RestartCount::new(1),
            },
            Admitted::NextRead {
                at,
                cause: crate::schedule::ReadCause::BudgetEmpty,
                delayed_seconds: 6,
            },
            Admitted::Trigger {
                key: Some(key.clone()),
                subject: crate::state::WaitSubject::OperationTrigger(op),
            },
            Admitted::Read {
                view: "machines".into(),
                arguments_digest: digest,
                bytes: 812,
                cursor: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:1:4".parse().unwrap(),
            },
            Admitted::Register {
                run: "agent:claude/run-77".parse().unwrap(),
                manifest: crate::delegation::RunManifest {
                    capability: CapabilityName::new("run.claude-run-77.query-logs.v1").unwrap(),
                    summary: "Query the logs.".into(),
                    resources: vec!["log:int-9313/mis".into()],
                    input: Some(serde_json::json!({"type": "object"})),
                },
            },
            Admitted::Proxied {
                key: key.clone(),
                proxied: crate::proxy::ProxiedRef {
                    operation: op,
                    authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap(),
                    capability: CapabilityName::new("machine.start.v1").unwrap(),
                    key: key.clone(),
                    state: "accepted".into(),
                },
            },
            Admitted::Step {
                key: "rename alpha".into(),
                workspace: "ws:apple/int-9299#app".into(),
                generation: 1,
                touched: vec!["src/a.txt".into()],
                touched_count: 1,
                snapshot: Some(crate::workspace::SnapshotRef {
                    reference: "ev_01M6GZ0NM81S1D9JQ8GS4GHR6F".parse().unwrap(),
                    operation: op,
                    content: digest,
                }),
            },
        ];
        let mut out: Vec<Body> = admitted.into_iter().map(Body::Admitted).collect();
        let bodies = [
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned,
                principal: person.clone(),
                delegation: Some(Delegation {
                    for_person: person.clone(),
                    ceiling: "c".into(),
                    expires: at,
                    granted_by: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                    proxy: None,
                    compute_allowance: None,
                }),
                key: key.clone(),
                capability: CapabilityName::new("machine.start.v1").unwrap(),
                payload_digest: digest,
                context: "work".parse().unwrap(),
                cause_cursor: Some(crate::cursor::Cursor {
                    authority: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap(),
                    epoch: crate::cursor::Epoch::FIRST,
                    seq: Seq::new(1),
                }),
                hops: Some(1),
                borrowed_leases: vec![lease],
            })),
            Body::Intent(IntentRecorded {
                effect: EffectClass::ReconcilableWrite,
                arguments: Value::Null,
                parent: Some(op),
                expires: Some(at),
                leases: vec![lease],
                restart_limit: Some(RestartLimit::default()),
                retention: Retention::LatestOnly,
                background: true,
                schedule: Some(crate::schedule::Schedule {
                    interval_seconds: 60,
                    jitter_seconds: 10,
                    while_failing_seconds: Some(30),
                    budget: crate::bucket::BucketKey::new("source:gitlab/example"),
                }),
                owner: Some(op),
            }),
            Body::EffectBegun(EffectBegun {
                provider: "p".into(),
                worker: "w".into(),
                restart: RestartCount::ZERO,
            }),
            Body::Receipt(ReceiptRecorded {
                provider: "p".into(),
                native: Value::Null,
                disposition: Some(DispositionKind::Pending),
                observation: Some(ObservedAttempt {
                    restart: RestartCount::ZERO,
                    fence: 3,
                    revision: None,
                    budget_ends: Some(at),
                    basis: None,
                    read_as_pending: Some(ReadAsPending::LookupFailed),
                }),
            }),
            Body::Receipt(ReceiptRecorded {
                provider: "p".into(),
                native: Value::Null,
                disposition: Some(DispositionKind::Absent),
                observation: Some(ObservedAttempt {
                    restart: RestartCount::ZERO,
                    fence: 3,
                    revision: Some("journal@41".into()),
                    budget_ends: None,
                    basis: Some(crate::effect::AbsenceBasis::ConvergingState),
                    read_as_pending: None,
                }),
            }),
            Body::Result(ResultRecorded {
                state: TerminalKind::Failed,
                summary: "s".into(),
                artifacts: vec![],
                error: Some(ResultError {
                    code: Code::Failed,
                    reason: reason::SW_EFFECT_FAILED,
                    message: "m".into(),
                    chain: vec![],
                    persistence: Persistence::Transient,
                }),
                last_entry: Some(EntryRef {
                    seq: Seq::new(1),
                    kind: EntryKind::EffectBegun,
                }),
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: Map::new(),
            }),
            Body::Published(Published { views: vec![] }),
            Body::Settled(Settled {
                leases_released: vec![],
                resource_generation: Some(1),
            }),
            Body::Note(Note {
                by: person,
                text: "t".into(),
                key: Some(key),
                revision: Some(1),
            }),
            Body::Resnapshot(Resnapshot {
                replaced: Some(Replaced {
                    from: Seq::new(1),
                    through: Seq::new(2),
                    entries: 2,
                }),
                retained: Some(RetainedBase {
                    runs: 1,
                    changes: 1,
                    previous: Some(Seq::new(1)),
                }),
                restarts: RestartCount::ZERO,
            }),
        ];
        out.extend(bodies);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOURNAL: &str = include_str!(
        "../../../docs/proposals/forge/core-platform/fixtures/journal-start-machine.jsonl"
    );

    #[test]
    fn every_fixture_line_reads_and_writes_back_unchanged() {
        for line in JOURNAL.lines() {
            let value: Value = serde_json::from_str(line).unwrap();
            let entry = Entry::from_json(value.clone()).unwrap();
            assert_eq!(entry.to_json().unwrap(), value, "{line}");
        }
    }

    /// Every kind's every member survives the row form, a payload member named as a header
    /// member, such as an admitted entry's `at`, among them.
    #[test]
    fn every_payload_reads_back_from_its_row() {
        let operation: OperationId = "op_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
        let at: Timestamp = "2026-11-08T10:00:00Z".parse().unwrap();
        for body in tests_support::full_bodies() {
            let kind = body.kind();
            let entry = Entry {
                seq: Seq::new(7),
                operation,
                at,
                body,
            };
            let row = entry.to_row().unwrap();
            let back = Entry::from_row(row).unwrap();
            // Once read, an entry reads back the same: an absent optional value and a null
            // one are one value to a payload, so the first read may settle on either.
            let again = Entry::from_row(back.to_row().unwrap()).unwrap();
            assert_eq!(again, back, "{kind}");
            assert_eq!(
                (back.seq, back.operation, back.at, back.kind()),
                (entry.seq, entry.operation, entry.at, kind)
            );
        }
        // The flat form loses an admitted entry's own `at` to the header's.
        let shadowed = tests_support::full_bodies()
            .into_iter()
            .map(|body| Entry {
                seq: Seq::new(7),
                operation,
                at,
                body,
            })
            .find(|e| e.body.to_members().is_ok_and(|m| m.contains_key("at")))
            .expect("an admitted entry with its own at");
        assert!(Entry::from_json(shadowed.to_json().unwrap()).is_err());
        assert!(Entry::from_row(shadowed.to_row().unwrap()).is_ok());
    }

    #[test]
    fn the_fixture_writes_the_kinds_in_journal_order() {
        let kinds: Vec<EntryKind> = JOURNAL
            .lines()
            .map(|line| serde_json::from_str::<Entry>(line).unwrap().kind())
            .collect();
        assert!(kinds.windows(2).all(|w| w[0] < w[1]), "{kinds:?}");
    }

    #[test]
    fn an_unknown_kind_or_member_is_unreadable_never_misread() {
        let line = JOURNAL.lines().next().unwrap();
        let mut value: Value = serde_json::from_str(line).unwrap();
        value["kind"] = "checkpoint".into();
        let unknown = Entry::from_json(value).unwrap_err();
        assert_eq!(unknown.reason, reason::SW_ENTRY_UNKNOWN);
        assert!(unknown.operation.is_some());

        let mut value: Value = serde_json::from_str(line).unwrap();
        value["colour"] = "blue".into();
        assert!(Entry::from_json(value).is_err());

        let admitted = serde_json::json!({
            "seq": 9, "operation": "op_01JBQ8M7A4C6E8G0J274N6Q8S0", "kind": "admitted",
            "at": "2026-11-03T15:04:05Z", "intent": "migrate", "key": "k"
        });
        assert!(Entry::from_json(admitted).is_err(), "migrate was removed");
    }

    #[test]
    fn a_payload_over_four_kibibytes_is_refused() {
        let operation: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
        let at: Timestamp = "2026-11-03T15:04:06Z".parse().unwrap();
        let receipt = |size: usize| {
            Body::Receipt(ReceiptRecorded {
                provider: "apple".into(),
                native: Value::String("x".repeat(size)),
                disposition: None,
                observation: None,
            })
        };
        let fits = NewEntry::new(operation, at, receipt(4000)).unwrap();
        assert!(fits.payload.len() <= MAX_PAYLOAD);
        let error = NewEntry::new(operation, at, receipt(MAX_PAYLOAD)).unwrap_err();
        assert_eq!(error.kind, EntryKind::Receipt);
        assert!(error.bytes > MAX_PAYLOAD);
    }

    #[test]
    fn admitted_intents_use_the_kebab_spelling() {
        let entry = Admitted::GiveWay {
            key: IntentKey::new("give-way-1").unwrap(),
        };
        let value = serde_json::to_value(&entry).unwrap();
        assert_eq!(value["intent"], "give-way");
        assert_eq!(entry.intent(), "give-way");
    }
}
