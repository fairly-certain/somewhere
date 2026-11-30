//! Interaction requests (capabilities.md, "Interaction requests"; fixtures decision 9): a
//! step that needs a person to act where Forge cannot see, such as a work VPN code, a
//! browser sign-in or the operating system's administrator prompt. A handler raises one by
//! answering [`Interacted::Ask`]. The kernel records it as a wait on the attempt's subject,
//! `attempt:<n>`, and on the attempt's deadline, with the interaction block, so the
//! Operation's [`InteractionState`] is a fold of its journal. The answer is an Intent under
//! the waiting Operation keyed by the attempt (`attempt-<n>`); an answer for any other
//! attempt, or a second one for the same attempt, is `attempt-superseded`.
//!
//! The secret never passes through Forge except a one-time code sent once to its consumer.
//! When the secret path is `stdin_once` or `request_body_once`, the answer carries that
//! code: the kernel holds it in memory until the woken handler takes it, once, and never
//! writes it to the log, a record or a Decision. A daemon that restarts before the handler
//! takes it has lost it, so the handler asks again as the next attempt. For every other
//! secret path the answer carries nothing: the person acts in the browser, the operating
//! system's prompt or the tool's own terminal, and the answer only says so, which wakes the
//! handler at once to check.
//!
//! A handler checks its outcome before it records success, so completion is shown only after
//! the check. A request may name a check interval: the wait then also wakes the handler at
//! that instant to check without an answer, and the handler raises the same request again,
//! which keeps the open attempt and its deadline. An attempt whose deadline passes with no
//! answer ends the Operation failed with a timeout: it is never assumed done.

use std::fmt;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::attempt::AttemptNo;
use crate::effect::Receipt;

/// The longest one-time code an answer may carry.
pub const MAX_CODE: usize = 512;

/// What a person is asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractionKind {
    CodeEntry,
    BrowserSignIn,
    LocalAdminPassword,
    Mfa,
    Confirm,
    Select,
    Input,
}

impl InteractionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            InteractionKind::CodeEntry => "code_entry",
            InteractionKind::BrowserSignIn => "browser_sign_in",
            InteractionKind::LocalAdminPassword => "local_admin_password",
            InteractionKind::Mfa => "mfa",
            InteractionKind::Confirm => "confirm",
            InteractionKind::Select => "select",
            InteractionKind::Input => "input",
        }
    }
}

/// Where the person acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Place {
    App,
    Terminal,
    Browser,
    OsPrompt,
}

/// How the secret moves (fixtures decision 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPath {
    None,
    StdinOnce,
    RequestBodyOnce,
    StaysWithTool,
}

impl SecretPath {
    /// Whether an answer carries a one-time code for the consumer.
    pub fn carries_code(self) -> bool {
        matches!(self, SecretPath::StdinOnce | SecretPath::RequestBodyOnce)
    }
}

/// The interaction block a wait records and the record shows: what the person is asked,
/// for which account and why, where, and which attempt answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interaction {
    pub kind: InteractionKind,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Shown before the person is asked for anything.
    pub purpose: String,
    #[serde(with = "attempt_key")]
    pub attempt: AttemptNo,
    pub place: Place,
    /// The process that receives a one-time code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer: Option<String>,
    pub secret_path: SecretPath,
    /// The consumer's own name for what it asked, so an answer is forwarded for the
    /// request it was given for. Not a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<String>,
}

impl Interaction {
    /// The request as a person reads it in a message: its kind and its account.
    pub fn describe(&self) -> String {
        let mut text = format!("the {} request", self.kind.as_str().replace('_', " "));
        if let Some(account) = &self.account {
            text.push_str(" for ");
            text.push_str(account);
        }
        text
    }
}

/// An attempt as its answer's key: `attempt-<n>`.
mod attempt_key {
    use super::*;

    pub(super) fn serialize<S: Serializer>(n: &AttemptNo, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&n.key())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<AttemptNo, D::Error> {
        let text = String::deserialize(d)?;
        text.strip_prefix("attempt-")
            .and_then(|n| n.parse::<std::num::NonZeroU32>().ok())
            .map(AttemptNo::new)
            .ok_or_else(|| serde::de::Error::custom(format!("{text:?} is not attempt-<n>")))
    }
}

/// What a handler raises: the interaction but its attempt, which the kernel assigns, how
/// long the attempt stays open, and how often the handler is woken to check without an
/// answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractionRequest {
    pub kind: InteractionKind,
    pub subject: String,
    pub account: Option<String>,
    pub purpose: String,
    pub place: Place,
    pub consumer: Option<String>,
    pub secret_path: SecretPath,
    pub request: Option<String>,
    /// How long a new attempt stays open.
    pub expiry: SignedDuration,
    /// How often the handler is woken to check without an answer.
    pub check: Option<SignedDuration>,
}

impl InteractionRequest {
    /// The block a wait records for `attempt`.
    pub fn block(&self, attempt: AttemptNo) -> Interaction {
        Interaction {
            kind: self.kind,
            subject: self.subject.clone(),
            account: self.account.clone(),
            purpose: self.purpose.clone(),
            attempt,
            place: self.place,
            consumer: self.consumer.clone(),
            secret_path: self.secret_path,
            request: self.request.clone(),
        }
    }
}

/// A one-time code on its way to its consumer. It is never printed, serialised or
/// journaled; its debug form names only its length.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(code: String) -> Self {
        Self(code)
    }

    /// The code, for the one call that forwards it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.chars().count()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} characters)", self.len())
    }
}

/// What became of the latest interaction a handler raised: its attempt and the consumer's
/// request it was raised for, whether the person answered it, and the one-time code the
/// answer delivered, which the kernel hands over once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractionReply {
    pub attempt: AttemptNo,
    pub request: Option<String>,
    // ast-grep-ignore: no-new-state-flag -- debt(flag): with code, a Pending or Answered { code } enum
    pub answered: bool,
    pub code: Option<Secret>,
}

/// A step that ran nothing at a provider: a person's work checked and found done, or the
/// daemon's own record, such as a saved approval. The result's output and summary; no
/// receipt is recorded, since a receipt is a provider's evidence of an effect.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Checked {
    pub output: Map<String, Value>,
    pub summary: String,
}

/// What an interactive handler answers: an effect that ran with its receipt, a step that
/// ran nothing at a provider, or a person to ask.
#[derive(Debug, Clone, PartialEq)]
pub enum Interacted {
    Done(Receipt),
    Checked(Checked),
    Ask(InteractionRequest),
    /// The handler waits on a subject, such as the next read of a recurring Operation,
    /// or until an instant, whichever comes first; the effect then runs again.
    Await(Await),
    /// A writer's effect ran with its receipt and made one step on a workspace it holds the
    /// writer Lease on, which the kernel commits with the result (crate::workspace).
    Stepped(Box<(Receipt, crate::workspace::WorkspaceStep)>),
}

/// A handler's wait on a subject that is not a person: the subject, and the instant the
/// effect runs again without it. The handler decides what the instant means when it runs
/// again; the kernel only wakes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Await {
    pub on: crate::state::WaitSubject,
    pub until: Timestamp,
    /// Why it waits, which the wait records beside its first subject.
    pub purpose: Option<String>,
}

/// What became of the latest interaction's attempt. Its only transition function is
/// [`InteractionState::apply`].
///
/// The record held three flags until phase 6 of the development loop plan. Every one of
/// their eight combinations is one the fold can reach, since the fold takes an answer, an
/// expiry and a closing wait in any order; the kernel itself reaches only the first six,
/// since it admits an answer and expires an attempt only while the attempt is open. Each
/// maps to the one variant that every reader sees the same as the flags it replaces: an
/// answer outlasts a later expiry or closing wait, and an expiry outlasts a closing wait.
///
/// | answered | expired | closed | Variant | How the fold reaches it |
/// | --- | --- | --- | --- | --- |
/// | no | no | no | `Open` | A wait raises the attempt |
/// | yes | no | no | `Answered` | An answer to the open attempt |
/// | no | yes | no | `Expired` | The deadline's wake while open |
/// | no | no | yes | `Closed` | A later wait that raised no interaction |
/// | yes | no | yes | `Answered` | Answered, then a wait that raised none |
/// | no | yes | yes | `Expired` | Expired, then a wait that raised none |
/// | yes | yes | no | `Answered` | An answer after the expiry: a journal only |
/// | yes | yes | yes | `Answered` | Both, closed before or after the answer: a journal only |
///
/// A wait that raises the same attempt again keeps the variant; one that raises another
/// attempt starts `Open`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionStatus {
    /// The attempt can still be answered.
    Open,
    /// The person answered it.
    Answered,
    /// Its deadline passed unanswered: the Operation ends failed with a timeout.
    Expired,
    /// A later wait raised no interaction before an answer or the deadline.
    Closed,
}

/// One thing an Operation's journal does to its latest interaction, as the fold reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionEvent<'e> {
    /// A wait raises `raised` as `attempt`, recorded `at`, open until `deadline`.
    Raise {
        raised: &'e Interaction,
        attempt: AttemptNo,
        at: Timestamp,
        deadline: Timestamp,
    },
    /// A wait that raises no interaction.
    Close,
    /// The wake of the time subject `at`, which the Operation's wait holds.
    Wake(Timestamp),
    /// An answer to `attempt`.
    Answer(AttemptNo),
}

/// The latest interaction an Operation's journal raised: the block, its attempt, when the
/// attempt was first raised and its deadline, and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractionState {
    pub raised: Interaction,
    pub attempt: AttemptNo,
    pub raised_at: Timestamp,
    pub deadline: Timestamp,
    status: InteractionStatus,
}

impl InteractionState {
    /// The latest interaction after `event`: the one place the fold changes it. Nothing is
    /// refused. A wait that raises the attempt it holds keeps its first instant and its
    /// variant and takes the block and deadline it names; one that raises another attempt
    /// starts it open. A wait that raises none closes an open attempt. The deadline's wake
    /// expires an open attempt. An answer to the attempt answers it, whatever became of it.
    pub fn apply(latest: &mut Option<Self>, event: InteractionEvent<'_>) {
        match (latest.as_mut(), event) {
            (
                Some(state),
                InteractionEvent::Raise {
                    raised,
                    attempt,
                    deadline,
                    ..
                },
            ) if state.attempt == attempt => {
                state.raised = raised.clone();
                state.deadline = deadline;
            }
            (
                Some(_) | None,
                InteractionEvent::Raise {
                    raised,
                    attempt,
                    at,
                    deadline,
                },
            ) => {
                *latest = Some(Self {
                    raised: raised.clone(),
                    attempt,
                    raised_at: at,
                    deadline,
                    status: InteractionStatus::Open,
                });
            }
            (Some(state), InteractionEvent::Close) => {
                state.status = match state.status {
                    InteractionStatus::Open => InteractionStatus::Closed,
                    kept @ (InteractionStatus::Answered
                    | InteractionStatus::Expired
                    | InteractionStatus::Closed) => kept,
                };
            }
            (Some(state), InteractionEvent::Wake(at)) if at == state.deadline => {
                state.status = match state.status {
                    InteractionStatus::Open => InteractionStatus::Expired,
                    kept @ (InteractionStatus::Answered
                    | InteractionStatus::Expired
                    | InteractionStatus::Closed) => kept,
                };
            }
            (Some(state), InteractionEvent::Answer(attempt)) if state.attempt == attempt => {
                state.status = InteractionStatus::Answered;
            }
            (Some(_), InteractionEvent::Wake(_) | InteractionEvent::Answer(_))
            | (None, InteractionEvent::Close | InteractionEvent::Wake(_))
            | (None, InteractionEvent::Answer(_)) => {}
        }
    }

    /// What became of the attempt.
    pub fn status(&self) -> InteractionStatus {
        self.status
    }

    /// Whether the attempt can still be answered.
    pub fn open(&self) -> bool {
        self.status == InteractionStatus::Open
    }

    /// Whether the person answered the attempt.
    pub fn is_answered(&self) -> bool {
        self.status == InteractionStatus::Answered
    }

    /// Whether its deadline passed with no answer.
    pub fn is_expired(&self) -> bool {
        self.status == InteractionStatus::Expired
    }

    /// Whether `request` raises this same attempt again: still open, the same kind and the
    /// same consumer request, so a check that found nothing changed keeps the person's
    /// attempt and its deadline.
    pub fn same(&self, request: &InteractionRequest) -> bool {
        self.open() && self.raised.kind == request.kind && self.raised.request == request.request
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_block_reads_and_writes_the_fixtures_spelling() {
        let text = r#"{"kind":"code_entry","subject":"work-vpn","account":"vpn","purpose":"GitLab.","attempt":"attempt-2","place":"app","consumer":"sw-vpnd","secret_path":"request_body_once","request":"d4e5f6"}"#;
        let block: Interaction = serde_json::from_str(text).unwrap();
        assert_eq!(block.attempt.get(), 2);
        assert!(block.secret_path.carries_code());
        assert_eq!(serde_json::to_string(&block).unwrap(), text);
        assert!(serde_json::from_str::<Interaction>(&text.replace("attempt-2", "2")).is_err());
        assert_eq!(block.describe(), "the code entry request for vpn");
    }

    #[test]
    fn a_secret_never_prints() {
        let secret = Secret::new("222222".into());
        assert_eq!(format!("{secret:?}"), "Secret(6 characters)");
        let reply = InteractionReply {
            attempt: AttemptNo::FIRST,
            request: None,
            answered: true,
            code: Some(secret),
        };
        assert!(!format!("{reply:?}").contains("222222"));
    }

    /// The three flags the record held before the enum, and the fold's code that set them,
    /// copied from `operation.rs` at 66eb2aa45, for the equivalence test.
    #[derive(Debug, Clone)]
    struct Flags {
        raised: Interaction,
        attempt: AttemptNo,
        raised_at: Timestamp,
        deadline: Timestamp,
        answered: bool,
        expired: bool,
        closed: bool,
    }

    impl Flags {
        fn open(&self) -> bool {
            !self.answered && !self.expired && !self.closed
        }

        fn same(&self, request: &InteractionRequest) -> bool {
            self.open()
                && self.raised.kind == request.kind
                && self.raised.request == request.request
        }

        fn apply(latest: &mut Option<Self>, event: InteractionEvent<'_>) {
            match event {
                InteractionEvent::Raise {
                    raised,
                    attempt,
                    at,
                    deadline,
                } => match latest {
                    Some(state) if state.attempt == attempt => {
                        state.raised = raised.clone();
                        state.deadline = deadline;
                    }
                    _ => {
                        *latest = Some(Flags {
                            raised: raised.clone(),
                            attempt,
                            raised_at: at,
                            deadline,
                            answered: false,
                            expired: false,
                            closed: false,
                        });
                    }
                },
                InteractionEvent::Close => {
                    if let Some(state) = latest {
                        state.closed = true;
                    }
                }
                InteractionEvent::Wake(at) => {
                    if let Some(state) = latest
                        && at == state.deadline
                        && state.open()
                    {
                        state.expired = true;
                    }
                }
                InteractionEvent::Answer(n) => {
                    if let Some(state) = latest
                        && state.attempt == n
                    {
                        state.answered = true;
                    }
                }
            }
        }
    }

    fn block(request: &str) -> Interaction {
        Interaction {
            kind: InteractionKind::CodeEntry,
            subject: "work-vpn".into(),
            account: None,
            purpose: "p".into(),
            attempt: AttemptNo::FIRST,
            place: Place::App,
            consumer: None,
            secret_path: SecretPath::None,
            request: Some(request.into()),
        }
    }

    fn request(request: &str) -> InteractionRequest {
        InteractionRequest {
            kind: InteractionKind::CodeEntry,
            subject: "work-vpn".into(),
            account: None,
            purpose: "p".into(),
            place: Place::App,
            consumer: None,
            secret_path: SecretPath::None,
            request: Some(request.into()),
            expiry: SignedDuration::from_mins(5),
            check: None,
        }
    }

    /// The flags as one variant, the doc comment's table.
    fn variant(flags: &Flags) -> InteractionStatus {
        match (flags.answered, flags.expired, flags.closed) {
            (false, false, false) => InteractionStatus::Open,
            (true, _, _) => InteractionStatus::Answered,
            (false, true, _) => InteractionStatus::Expired,
            (false, false, true) => InteractionStatus::Closed,
        }
    }

    /// Every answer a reader of the record takes, from the flags and from the enum, equal.
    fn same_answers(old: Option<&Flags>, new: Option<&InteractionState>, at: &[usize]) {
        let (old, new) = match (old, new) {
            (None, None) => return,
            (Some(old), Some(new)) => (old, new),
            (old, new) => panic!("after {at:?}: {old:?} against {new:?}"),
        };
        let requests = [request("one"), request("two")];
        assert_eq!(
            (
                &old.raised,
                old.attempt,
                old.raised_at,
                old.deadline,
                old.open(),
                old.answered,
                old.expired && !old.answered,
                requests.iter().map(|r| old.same(r)).collect::<Vec<_>>(),
                variant(old),
            ),
            (
                &new.raised,
                new.attempt,
                new.raised_at,
                new.deadline,
                new.open(),
                new.is_answered(),
                new.is_expired(),
                requests.iter().map(|r| new.same(r)).collect::<Vec<_>>(),
                new.status(),
            ),
            "after the events {at:?}"
        );
    }

    /// Drives the old flags and the enum with every sequence of up to `depth` events,
    /// comparing every answer after each, and returns each flag combination reached.
    fn drive(
        events: &[InteractionEvent<'_>],
        honest: bool,
        depth: usize,
    ) -> std::collections::BTreeSet<(bool, bool, bool)> {
        fn walk(
            events: &[InteractionEvent<'_>],
            honest: bool,
            depth: usize,
            old: &Option<Flags>,
            new: &Option<InteractionState>,
            at: &mut Vec<usize>,
            reached: &mut std::collections::BTreeSet<(bool, bool, bool)>,
        ) {
            if let Some(o) = old {
                reached.insert((o.answered, o.expired, o.closed));
            }
            if at.len() == depth {
                return;
            }
            for (i, event) in events.iter().enumerate() {
                // The kernel admits an answer, and expires an attempt, only while it is open.
                let needs_open = matches!(
                    event,
                    InteractionEvent::Answer(_) | InteractionEvent::Wake(_)
                );
                if honest && needs_open && !new.as_ref().is_some_and(InteractionState::open) {
                    continue;
                }
                let (mut o, mut n) = (old.clone(), new.clone());
                Flags::apply(&mut o, *event);
                InteractionState::apply(&mut n, *event);
                at.push(i);
                same_answers(o.as_ref(), n.as_ref(), at);
                walk(events, honest, depth, &o, &n, at, reached);
                at.pop();
            }
        }
        let mut reached = std::collections::BTreeSet::new();
        walk(
            events,
            honest,
            depth,
            &None,
            &None,
            &mut Vec::new(),
            &mut reached,
        );
        reached
    }

    #[test]
    fn the_enum_answers_as_the_three_flags_did_after_every_sequence_of_events() {
        let (one, two) = (block("one"), block("two"));
        let t = |s: &str| s.parse::<Timestamp>().expect("an instant");
        let (raised, early, late) = (
            t("2026-11-17T09:00:00Z"),
            t("2026-11-17T09:05:00Z"),
            t("2026-11-17T09:10:00Z"),
        );
        let second = AttemptNo::FIRST.next();
        let raise = |raised_block, attempt, at, deadline| InteractionEvent::Raise {
            raised: raised_block,
            attempt,
            at,
            deadline,
        };
        let events = [
            raise(&one, AttemptNo::FIRST, raised, early),
            raise(&two, AttemptNo::FIRST, early, late),
            raise(&one, second, early, late),
            InteractionEvent::Close,
            InteractionEvent::Wake(early),
            InteractionEvent::Wake(late),
            InteractionEvent::Answer(AttemptNo::FIRST),
            InteractionEvent::Answer(second),
        ];
        let all = drive(&events, false, 6);
        assert_eq!(all.len(), 8, "the fold reaches every combination: {all:?}");
        // The kernel's own paths reach six: never an answer and an expiry both.
        let honest = drive(&events, true, 6);
        let want: std::collections::BTreeSet<_> = [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (true, false, true),
            (false, true, true),
        ]
        .into_iter()
        .collect();
        assert_eq!(honest, want);
    }
}
