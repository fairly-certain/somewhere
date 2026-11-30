//! Recovery revisions (durability design, "Preserve meaning through an upgrade"; README
//! vocabulary: "a Generation pinned on the Operation beside its schema digest").
//!
//! Equal argument shapes are not a compatibility declaration, so the kernel does not read
//! them as one. An Operation pins its capability's recovery revision at acceptance, and a
//! build resumes it only when the revision is the build's own or one an interrupted history
//! proves the build's hook finishes:
//!
//! - **The default revision is derived, never remembered.** It is the digest of the
//!   capability's registration as recovery reads it: its name, input and output schema
//!   digests, its effect class (a reconcilable write's class carries its hook), the class of
//!   the provider its lookups ask for the arguments given, and its semantic revision. A
//!   change to any of them changes the revision without a person.
//! - **A person bumps only the semantic revision**, for a change of meaning under unchanged
//!   shapes: what the effect does, how a receipt is read, how the hook reconciles, or the
//!   order of a composite's children.
//! - **A reconcilable write ships an interrupted history of its own revision**, or
//!   registration refuses it: the arguments of an Operation whose journal holds an
//!   `effect_begun` and no receipt, the provider's state at the interruption
//!   ([`Interruption`]), and what the hook answers for it. Nothing done answers the
//!   disposition the history declares. Effect ran first runs the hook's own effect under the
//!   replayed attempt on the family's test provider, and the hook must then answer
//!   completed. It ships both, or the history with nothing done and a typed statement of
//!   why its test provider cannot perform the work ([`CannotPerform`]), or registration
//!   refuses it. A bump leaves the histories of the earlier semantic revision naming a
//!   revision the build no longer has, which registration refuses too, so the bump and its
//!   new histories land in one commit.
//! - **A history of an earlier revision declares it resumable.** It names that revision by
//!   the digest its Operations pinned and is replayed through this build's hook like the
//!   build's own. Nothing else makes an earlier revision resumable, and nothing transforms a
//!   saved history: work no history proves is finished under the build that accepted it, or
//!   abandoned.
//!
//! [`Reading`] is how a build stands to one pinned revision, and the `generations` View,
//! the install check and the step loop all read it.

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_digest::{CanonicalError, Digest, Recovery};

use crate::attempt::{Attempt, Fence, RestartCount};
use crate::effect::{DispositionKind, Effect, EffectCall, EffectFuture};
use crate::error::EffectError;
use crate::id::OperationId;
use crate::principal::{CapabilityName, IntentKey};
use crate::registry::CapabilityDecl;

/// What a capability declares about the meaning of its interrupted work.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RecoveryDecl {
    /// Bumped by a person for a change of meaning the shapes do not show. It starts at
    /// zero.
    pub semantic: u32,
    /// The interrupted histories this build's hook is proven on: for a reconcilable write,
    /// one of its own revision with nothing done and one whose effect ran, and one for each
    /// earlier revision whose interrupted work this build resumes.
    pub histories: Vec<InterruptedHistory>,
    /// Why a reconcilable write ships no history of its own revision whose effect ran: its
    /// test provider cannot perform the work. None for one that ships that history, and for
    /// every other capability.
    pub cannot_perform: Option<CannotPerform>,
}

/// Why a reconcilable write's test provider cannot perform its work, so no history whose
/// effect ran is replayed for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotPerform {
    /// The test provider answers each lookup from what a test queues, not from work it
    /// performed, so a replayed effect leaves nothing for the lookup to read.
    ScriptedLookups,
    /// The test provider never finishes the effect, so a replay would wait for ever.
    NeverFinishes,
}

impl std::fmt::Display for CannotPerform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CannotPerform::ScriptedLookups => {
                "its test provider answers lookups from a script, not from work it performed"
            }
            CannotPerform::NeverFinishes => "its test provider never finishes the effect",
        })
    }
}

/// A reconcilable write's journal cut after `effect_begun` with no receipt: the arguments
/// its Operation was accepted with, the revision it pinned, and what the provider holds at
/// the interruption, which fixes what this build's hook answers when recovery asks about the
/// attempt.
#[derive(Debug, Clone, PartialEq)]
pub struct InterruptedHistory {
    pub of: HistoryOf,
    pub arguments: Value,
    pub at: Interruption,
}

/// What the provider holds when a history's process is lost between `effect_begun` and the
/// receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interruption {
    /// The provider never received the work. The hook answers `answers`: absent, so recovery
    /// runs the write again under the same attempt, pending, so it waits, or unknown, so it
    /// asks a person.
    NothingDone { answers: DispositionKind },
    /// The effect ran to its end and only the receipt was lost. A replay runs the hook's own
    /// effect under the replayed attempt first, and the hook must answer completed, so
    /// recovery takes the outcome and never runs the write again.
    EffectRan,
}

/// The revision an interrupted history's Operation pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryOf {
    /// This build's own revision at the semantic revision named. Registration refuses one
    /// whose semantic revision is not the capability's.
    Own { semantic: u32 },
    /// An earlier build's revision, by the digest its Operations pinned: the declaration
    /// that this build resumes them.
    Earlier(Digest<Recovery>),
}

impl InterruptedHistory {
    /// A history of this build's own revision at `semantic` whose provider never received
    /// the work.
    pub fn own(semantic: u32, arguments: Value, answers: DispositionKind) -> Self {
        Self {
            of: HistoryOf::Own { semantic },
            arguments,
            at: Interruption::NothingDone { answers },
        }
    }

    /// A history of an earlier build's revision whose provider never received the work,
    /// which declares that revision resumable.
    pub fn earlier(revision: Digest<Recovery>, arguments: Value, answers: DispositionKind) -> Self {
        Self {
            of: HistoryOf::Earlier(revision),
            arguments,
            at: Interruption::NothingDone { answers },
        }
    }

    /// A history of `of` whose effect ran to its end before the receipt was lost.
    pub fn effect_ran(of: HistoryOf, arguments: Value) -> Self {
        Self {
            of,
            arguments,
            at: Interruption::EffectRan,
        }
    }

    /// The disposition the hook must answer for the interrupted attempt.
    pub fn answers(&self) -> DispositionKind {
        match self.at {
            Interruption::NothingDone { answers } => answers,
            Interruption::EffectRan => DispositionKind::Completed,
        }
    }
}

/// The recovery revision of `decl` for an Operation with `arguments`.
pub fn revision(
    decl: &CapabilityDecl,
    arguments: &Value,
) -> Result<Digest<Recovery>, CanonicalError> {
    revision_at(decl, decl.recovery.semantic, arguments)
}

/// The revision `decl` has at semantic revision `semantic`, with its present shapes.
pub(crate) fn revision_at(
    decl: &CapabilityDecl,
    semantic: u32,
    arguments: &Value,
) -> Result<Digest<Recovery>, CanonicalError> {
    let provider = match &decl.effect {
        Effect::ReconcilableWrite(handler) => Some(handler.class(arguments).name()),
        Effect::RepeatableRead(_) | Effect::IdempotentWrite(_) | Effect::NonReplayable(_) => None,
    };
    let registration = json!({
        "capability": decl.name.as_str(),
        "schema_in": decl.input.digest().to_string(),
        "schema_out": decl.output.digest().to_string(),
        "effect": decl.class().as_str(),
        "provider_class": provider,
        "semantic": semantic,
    });
    sw_digest::digest(&registration.to_string())
}

/// How a build's handler stands to the recovery revision an Operation pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// The build's own revision.
    Own,
    /// An earlier revision one of the build's interrupted histories proves.
    Proven,
    /// A revision the build neither has nor proves: the Operation is finished under the
    /// build that accepted it, or abandoned. `pinned` is none for an Operation accepted
    /// before recovery revisions; `current` is none when the build's own cannot be derived.
    Changed {
        pinned: Option<Digest<Recovery>>,
        current: Option<Digest<Recovery>>,
    },
}

impl Reading {
    /// How `decl` stands to `pinned`, the revision an Operation with `arguments` pinned.
    pub fn of(
        decl: &CapabilityDecl,
        pinned: Option<Digest<Recovery>>,
        arguments: &Value,
    ) -> Reading {
        let current = revision(decl, arguments).ok();
        match pinned {
            Some(p) if Some(p) == current => Reading::Own,
            Some(p) if decl.recovery.proves(p) => Reading::Proven,
            pinned => Reading::Changed { pinned, current },
        }
    }

    pub fn resumes(self) -> bool {
        matches!(self, Reading::Own | Reading::Proven)
    }
}

impl RecoveryDecl {
    /// Whether one of the histories names `revision` as an earlier build's.
    pub fn proves(&self, revision: Digest<Recovery>) -> bool {
        self.histories
            .iter()
            .any(|h| h.of == HistoryOf::Earlier(revision))
    }
}

/// Why a declaration's histories are refused at registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryProblem {
    /// A reconcilable write with no history of its own revision with nothing done.
    Missing { semantic: u32 },
    /// A reconcilable write with neither a history of its own revision whose effect ran nor
    /// a statement of why its test provider cannot perform the work.
    EffectRanMissing { semantic: u32 },
    /// A reconcilable write with both a history whose effect ran and a statement that its
    /// test provider cannot perform the work.
    EffectRanContradicted(CannotPerform),
    /// A history of an own semantic revision the capability no longer has: `pinned` is the
    /// revision its Operations pinned, by which it is named as an earlier build's.
    Stale {
        semantic: u32,
        pinned: Digest<Recovery>,
    },
    /// A history, or a statement about its test provider, on a capability that is not a
    /// reconcilable write, whose interrupted work no lookup answers.
    NotReconcilable,
    /// Its own history's arguments are not ones the input schema admits.
    Arguments(String),
    /// The revision cannot be derived.
    Digest(String),
}

impl std::fmt::Display for HistoryProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HistoryProblem::Missing { semantic } => write!(
                f,
                "a reconcilable write ships an interrupted history of its own revision (semantic {semantic}) with nothing done: the arguments of an Operation with effect_begun and no receipt, and the disposition its hook answers"
            ),
            HistoryProblem::EffectRanMissing { semantic } => write!(
                f,
                "a reconcilable write ships an interrupted history of its own revision (semantic {semantic}) whose effect ran, which its family's test proves answers completed, or states in recovery.cannot_perform why its test provider cannot perform the work"
            ),
            HistoryProblem::EffectRanContradicted(why) => write!(
                f,
                "it ships a history whose effect ran and also states that {why}: keep the one that is true"
            ),
            HistoryProblem::Stale { semantic, pinned } => write!(
                f,
                "its interrupted history of semantic revision {semantic} names a revision this build no longer has: name it as the earlier revision {pinned} if this build resumes that work, or delete it"
            ),
            HistoryProblem::NotReconcilable => f.write_str(
                "only a reconcilable write has interrupted histories; a revision of any other capability resumes only as its own",
            ),
            HistoryProblem::Arguments(reason) => {
                write!(f, "its own interrupted history's arguments: {reason}")
            }
            HistoryProblem::Digest(reason) => write!(f, "its recovery revision: {reason}"),
        }
    }
}

/// What is wrong with `decl`'s histories, if anything.
pub fn history_problem(decl: &CapabilityDecl) -> Option<HistoryProblem> {
    let histories = &decl.recovery.histories;
    if !matches!(decl.effect, Effect::ReconcilableWrite(_)) {
        let declared = !histories.is_empty() || decl.recovery.cannot_perform.is_some();
        return declared.then_some(HistoryProblem::NotReconcilable);
    }
    let semantic = decl.recovery.semantic;
    let mut nothing_done = false;
    let mut effect_ran = false;
    for history in histories {
        let HistoryOf::Own { semantic: at } = history.of else {
            continue;
        };
        if at != semantic {
            return Some(match revision_at(decl, at, &history.arguments) {
                Ok(pinned) => HistoryProblem::Stale {
                    semantic: at,
                    pinned,
                },
                Err(e) => HistoryProblem::Digest(e.to_string()),
            });
        }
        if let Err(reason) = decl.input.check(&history.arguments) {
            return Some(HistoryProblem::Arguments(reason));
        }
        if let Err(e) = revision(decl, &history.arguments) {
            return Some(HistoryProblem::Digest(e.to_string()));
        }
        match history.at {
            Interruption::NothingDone { .. } => nothing_done = true,
            Interruption::EffectRan => effect_ran = true,
        }
    }
    if !nothing_done {
        return Some(HistoryProblem::Missing { semantic });
    }
    match (effect_ran, decl.recovery.cannot_perform) {
        (true, None) | (false, Some(_)) => None,
        (false, None) => Some(HistoryProblem::EffectRanMissing { semantic }),
        (true, Some(why)) => Some(HistoryProblem::EffectRanContradicted(why)),
    }
}

/// The Operation a replayed history of `capability` is asked about: no Operation of any
/// store, since its ULID's instant is the epoch. Each capability and interruption has its
/// own, so a history whose effect ran never answers for another history replayed on the same
/// test provider.
fn replayed(capability: &CapabilityName, at: Interruption) -> OperationId {
    // FNV-1a: stable across builds, and nothing reads it but the test provider.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in capability.as_str().bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    let state = match at {
        Interruption::NothingDone { .. } => 0,
        Interruption::EffectRan => 1,
    };
    OperationId::from_parts(Timestamp::UNIX_EPOCH, (u128::from(hash) << 1) | state)
}

/// Why a replay did not answer, or answered other than its history declares.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ReplayError {
    #[error("{0} is not a reconcilable write, so no lookup answers its interrupted work")]
    NotReconcilable(String),
    #[error("the hook's own effect failed on the test provider: {0}")]
    Effect(EffectError),
    #[error("the hook failed its lookup: {0}")]
    Lookup(EffectError),
    #[error(
        "the hook answered {answered:?} where its history declares {declared:?}, so the history does not prove the hook finishes its interrupted work"
    )]
    Answered {
        declared: DispositionKind,
        answered: DispositionKind,
    },
}

/// Replays `history` through `decl`'s hook and checks the answer against what the history
/// declares: the proof a history carries into the install check's `Proven` standing.
pub fn prove(
    decl: &CapabilityDecl,
    history: &InterruptedHistory,
) -> EffectFuture<'static, Result<(), ReplayError>> {
    let declared = history.answers();
    let answer = replay(decl, history);
    Box::pin(async move {
        let answered = answer.await?;
        if answered == declared {
            Ok(())
        } else {
            Err(ReplayError::Answered { declared, answered })
        }
    })
}

/// Asks `decl`'s hook about `history`'s interrupted attempt, as recovery does after a
/// process loss between `effect_begun` and the receipt: restart zero under the first fence,
/// with no Lease bound and no workspace step. For a history whose effect ran, the hook's own
/// effect runs first under that same attempt. The answer's kind is what the history must
/// declare; a caller polls the future over the provider the hook was composed with.
pub fn replay(
    decl: &CapabilityDecl,
    history: &InterruptedHistory,
) -> EffectFuture<'static, Result<DispositionKind, ReplayError>> {
    let Effect::ReconcilableWrite(handler) = decl.effect.clone() else {
        let name = decl.name.to_string();
        return Box::pin(async move { Err(ReplayError::NotReconcilable(name)) });
    };
    let capability = decl.name.clone();
    let arguments = history.arguments.clone();
    let at = history.at;
    let provider = decl.instance_in(&arguments);
    Box::pin(async move {
        let attempt = Attempt {
            operation: replayed(&capability, at),
            restart: RestartCount::ZERO,
            fence: Fence::FIRST,
        };
        let key = IntentKey::new("interrupted-history")
            .map_err(|e| ReplayError::NotReconcilable(e.to_string()))?;
        let daemon = crate::effect::DaemonIdentity {
            id: crate::id::DaemonId::from_parts(Timestamp::UNIX_EPOCH, 0),
            earlier: Vec::new(),
        };
        let context = crate::context::ContextId::default();
        let call = EffectCall {
            attempt: &attempt,
            daemon: &daemon,
            context: &context,
            capability: &capability,
            arguments: &arguments,
            provider: &provider,
            fences: &[],
            children: &[],
            key: &key,
            accepted: Timestamp::UNIX_EPOCH,
            leases: &[],
            steps: &[],
            missing: &[],
            delegation: None,
        };
        match at {
            Interruption::NothingDone { .. } => {}
            Interruption::EffectRan => {
                handler.execute(call).await.map_err(ReplayError::Effect)?;
            }
        }
        handler
            .reconcile(call)
            .await
            .map(|answer| answer.kind())
            .map_err(ReplayError::Lookup)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::effect::{Disposition, Execute, Observation, Receipt, Reconcilable};
    use crate::principal::CapabilityName;
    use crate::schema::SchemaDoc;

    struct Absent;

    impl Execute for Absent {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(std::future::pending())
        }
    }

    impl Reconcilable for Absent {
        fn reconcile<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
            let machine = call.arguments["machine"].clone();
            Box::pin(async move {
                Ok(Disposition::absent(
                    Observation {
                        provider: "test".into(),
                        native: machine,
                    },
                    "listing 1",
                ))
            })
        }
    }

    fn decl(input: &str) -> CapabilityDecl {
        CapabilityDecl::new(
            CapabilityName::new("machine.start.v1").unwrap_or_else(|_| unreachable!()),
            SchemaDoc::parse(input).unwrap_or_else(|_| unreachable!()),
            SchemaDoc::parse(r#"{"type":"object"}"#).unwrap_or_else(|_| unreachable!()),
            Effect::ReconcilableWrite(Arc::new(Absent)),
            "local",
        )
    }

    const INPUT: &str =
        r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#;

    /// The revision moves with every part recovery reads, and a person moves it for a
    /// change of meaning under the same shapes.
    #[test]
    fn a_revision_moves_with_its_shapes_and_its_semantic_revision() {
        let arguments = json!({"machine": "local/int-1"});
        let base = decl(INPUT);
        let at = |d: &CapabilityDecl| revision(d, &arguments).ok();
        assert_eq!(at(&base), at(&decl(INPUT)));
        let mut bumped = decl(INPUT);
        bumped.recovery.semantic = 1;
        assert_ne!(at(&base), at(&bumped));
        let wider = decl(r#"{"type":"object","properties":{"machine":{"type":"string"}}}"#);
        assert_ne!(at(&base), at(&wider));
        let mut idempotent = decl(INPUT);
        idempotent.effect = Effect::IdempotentWrite(Arc::new(Absent));
        assert_ne!(at(&base), at(&idempotent));
    }

    /// A reconcilable write needs a history of its own revision; a bump leaves the old one
    /// stale, named by the digest its Operations pinned, until it is renamed as an earlier
    /// revision's or deleted.
    #[test]
    fn registration_reads_the_histories_against_the_semantic_revision() {
        let arguments = json!({"machine": "local/int-1"});
        let mut start = decl(INPUT);
        assert_eq!(
            history_problem(&start),
            Some(HistoryProblem::Missing { semantic: 0 })
        );
        start.recovery.histories.push(InterruptedHistory::own(
            0,
            arguments.clone(),
            DispositionKind::Absent,
        ));
        // Nothing done alone is half the proof (F47): the state where the effect ran needs
        // its history or a statement of why the test provider cannot perform the work.
        assert_eq!(
            history_problem(&start),
            Some(HistoryProblem::EffectRanMissing { semantic: 0 })
        );
        start.recovery.cannot_perform = Some(CannotPerform::ScriptedLookups);
        assert_eq!(history_problem(&start), None);
        start
            .recovery
            .histories
            .push(InterruptedHistory::effect_ran(
                HistoryOf::Own { semantic: 0 },
                arguments.clone(),
            ));
        assert_eq!(
            history_problem(&start),
            Some(HistoryProblem::EffectRanContradicted(
                CannotPerform::ScriptedLookups
            ))
        );
        start.recovery.cannot_perform = None;
        assert_eq!(history_problem(&start), None);
        // A history whose effect ran is not the one with nothing done.
        let ran_only = CapabilityDecl {
            recovery: RecoveryDecl {
                histories: vec![start.recovery.histories[1].clone()],
                ..RecoveryDecl::default()
            },
            ..decl(INPUT)
        };
        assert_eq!(
            history_problem(&ran_only),
            Some(HistoryProblem::Missing { semantic: 0 })
        );
        let before = revision(&start, &arguments).ok();
        start.recovery.semantic = 1;
        let Some(HistoryProblem::Stale {
            semantic: 0,
            pinned,
        }) = history_problem(&start)
        else {
            unreachable!("a bump leaves the history of semantic 0 stale")
        };
        assert_eq!(Some(pinned), before);
        start.recovery.histories = vec![
            InterruptedHistory::earlier(pinned, arguments.clone(), DispositionKind::Absent),
            InterruptedHistory::own(1, arguments.clone(), DispositionKind::Absent),
            InterruptedHistory::effect_ran(HistoryOf::Own { semantic: 1 }, arguments.clone()),
        ];
        assert_eq!(history_problem(&start), None);
        assert_eq!(
            Reading::of(&start, Some(pinned), &arguments),
            Reading::Proven
        );
        let current = revision(&start, &arguments).ok();
        assert_eq!(Reading::of(&start, current, &arguments), Reading::Own);
        assert_eq!(
            Reading::of(&start, None, &arguments),
            Reading::Changed {
                pinned: None,
                current
            }
        );
        let mut read = decl(INPUT);
        read.effect = Effect::RepeatableRead(Arc::new(Absent));
        assert_eq!(history_problem(&read), None);
        read.recovery.cannot_perform = Some(CannotPerform::NeverFinishes);
        assert_eq!(
            history_problem(&read),
            Some(HistoryProblem::NotReconcilable)
        );
        read.recovery.cannot_perform = None;
        read.recovery.histories.push(InterruptedHistory::own(
            0,
            arguments,
            DispositionKind::Absent,
        ));
        assert_eq!(
            history_problem(&read),
            Some(HistoryProblem::NotReconcilable)
        );
    }

    /// A replay asks the hook about the history's attempt and answers the disposition's
    /// kind.
    #[test]
    fn a_replay_answers_the_hooks_disposition() {
        let start = decl(INPUT);
        let history = InterruptedHistory::own(
            0,
            json!({"machine": "local/int-1"}),
            DispositionKind::Absent,
        );
        let answer = poll(replay(&start, &history));
        assert_eq!(answer, Ok(DispositionKind::Absent));
        assert_eq!(poll(prove(&start, &history)), Ok(()));
    }

    /// A provider that keeps what it ran by attempt, as a reconcilable write's provider
    /// promises. `forgets` plants the bug: its lookup answers absent after the effect ran.
    #[derive(Default)]
    struct Kept {
        ran: std::sync::Mutex<Vec<Attempt>>,
        forgets: bool,
    }

    fn started() -> Receipt {
        Receipt {
            provider: "test".into(),
            native: json!({"started": true}),
            output: serde_json::Map::new(),
            summary: "started".into(),
            resource_generation: None,
        }
    }

    impl Execute for Kept {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            self.ran
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(*call.attempt);
            Box::pin(async { Ok(started()) })
        }
    }

    impl Reconcilable for Kept {
        fn reconcile<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
            let ran = self
                .ran
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(call.attempt);
            let observation = Observation {
                provider: "test".into(),
                native: json!({"ran": ran}),
            };
            let answer = if ran && !self.forgets {
                Disposition::Completed {
                    outcome: started(),
                    observation,
                }
            } else {
                Disposition::absent(observation, "listing 1")
            };
            Box::pin(async move { Ok(answer) })
        }
    }

    /// A history whose effect ran runs the hook's own effect under the replayed attempt, so
    /// a hook that keeps its work answers completed, and the same capability's history with
    /// nothing done still answers absent: each interruption is asked about its own attempt.
    /// A hook whose lookup answers absent after the effect ran fails the proof (F47).
    #[test]
    fn a_history_whose_effect_ran_proves_the_hook_answers_completed() {
        let arguments = json!({"machine": "local/int-1"});
        let mut start = decl(INPUT);
        start.effect = Effect::ReconcilableWrite(Arc::new(Kept::default()));
        let ran = InterruptedHistory::effect_ran(HistoryOf::Own { semantic: 0 }, arguments.clone());
        let nothing = InterruptedHistory::own(0, arguments.clone(), DispositionKind::Absent);
        assert_eq!(ran.answers(), DispositionKind::Completed);
        assert_eq!(poll(prove(&start, &ran)), Ok(()));
        assert_eq!(poll(prove(&start, &nothing)), Ok(()));

        start.effect = Effect::ReconcilableWrite(Arc::new(Kept {
            forgets: true,
            ..Kept::default()
        }));
        assert_eq!(
            poll(prove(&start, &ran)),
            Err(ReplayError::Answered {
                declared: DispositionKind::Completed,
                answered: DispositionKind::Absent,
            })
        );
        // The hook that never answers its effect is the one a history with nothing done
        // cannot catch.
        assert_eq!(poll(prove(&start, &nothing)), Ok(()));
    }

    fn poll<T>(mut future: EffectFuture<'static, T>) -> T {
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        match future.as_mut().poll(&mut context) {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => unreachable!("the test hook answers at once"),
        }
    }
}
