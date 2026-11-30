//! Class laws (development-loop-plan.md, "Phase 6", item F): a check that a registered verb's
//! handler behaves as the effect class it declares, run in a family's fake world.
//!
//! A family supplies two things: its registered declarations, whose handlers are bound to its
//! fakes, and a [`World`], which observes those fakes as one comparable JSON value. The laws
//! call each handler as the kernel's driver does ([`crate::snapshot::DirectCall`]) and compare
//! the observations and answers. The laws, one for each class:
//!
//! - **Repeatable read** ([`repeatable_read`]): a run leaves the observation as it was, and a
//!   second run, made as the kernel runs it again (the same Operation, its restart count
//!   raised by one), answers as the first did over that unchanged world, but for the members
//!   the family names as honestly varying ([`Case::varies`]), each with its reason.
//! - **Idempotent write** ([`idempotent_write`]): run once, and again as the kernel runs it
//!   again, the world after the second run is the world after the first, the second run does
//!   not fail where the first answered, and it answers as the first did, but for the members
//!   named as varying: the kernel records only the rerun's receipt, so a different answer is
//!   what a caller sees. The law also asks whether the first run left a trace in the world.
//!   A run that left none was not seen to write, so "twice equals once" would compare two
//!   equal snapshots: such a case must say where its effect is ([`Case::in_receipt`], when it
//!   is the receipt the kernel folds, whose comparison is then the check) or that the law has
//!   no teeth for it ([`Case::traceless`]), counted and printed. A mark that a traced run
//!   carries fails, so the mark cannot rot.
//! - **Reconcilable write** ([`reconcilable_write`]): every interrupted history the declaration
//!   ships has its answer. Before anything runs, the lookup for a history whose provider never
//!   received the work answers what the history says, as often as it is asked, and leaves the
//!   world as it was. For a history whose effect ran, the effect runs and answers, and then
//!   the lookup answers completed, as often as it is asked, and leaves the world as it was: a
//!   lookup never performs the effect. A declaration that ships no history whose effect ran
//!   says why ([`sw_kernel_types::CannotPerform`]), and that half is not checked. Stated limit:
//!   only those two endings are checked, never an effect lost half done.
//! - **Non-replayable**: no law runs. The class promises only that the kernel never runs it
//!   again, and the types already hold what can be held: [`sw_kernel_types::Effect::NonReplayable`]
//!   holds no lookup, and a draft of such a verb cannot be given histories (`.recovery(..)`
//!   exists only for a reconcilable write). Its row is [`Row::NonReplayable`], counted.
//!
//! A run "answers" only when it finished: done, checked or stepped. An interactive verb is run
//! through its step, as the driver runs it; when the step asks a person, the world does what
//! the person would ([`World::answer`]) and the case's reply ([`Case::reply`]) answers once.
//! An ask or a wait still open after that fails the row, saying what was left open.
//!
//! Completeness: [`Table::check`] walks the registered declarations and fails for a verb with no
//! row, a row with no verb, a row checked other than once, and a row whose kind is not the
//! declaration's class, so a class change without new law inputs fails. A handler that breaks
//! its class on honest code is [`Row::Known`] with the finding's text: its law must still fail,
//! so a fixed handler fails the table until the row is restored.

use std::future::Future;

use serde_json::{Value, json};
use sw_kernel_types::{
    CapabilityDecl, ChildOutcome, Disposition, Effect, EffectCall, EffectClass, EffectError,
    Execute, Interacted, InteractionReply, Interruption, OperationId,
};

use crate::snapshot::DirectCall;

mod compare;
mod rest;
mod table;

pub use compare::{answer, difference};
pub use rest::{Driven, come_to_rest, until};
pub use table::Table;

/// A family's fake world as the laws observe it.
pub trait World {
    /// Everything a verb could change, as one value two observations compare by equality:
    /// what the fakes hold and what they were asked to do. A member that changes with no
    /// run, such as a clock, has no place in it.
    fn observe(&self) -> impl Future<Output = Value>;

    /// Runs `decl` for `case`. By default it is [`drive`], the handler called as the driver
    /// calls it; a family whose composite is run whole, children and all, through its fake
    /// daemon answers here with the composite's result.
    fn run(
        &self,
        decl: &CapabilityDecl,
        case: &Case,
    ) -> impl Future<Output = Result<Interacted, EffectError>>
    where
        Self: Sized,
    {
        drive(self, decl, case)
    }

    /// What the person does when `decl`'s step asks, before the case's reply answers it; by
    /// default nothing.
    fn answer(&self, decl: &CapabilityDecl) -> impl Future<Output = ()> {
        let _ = decl;
        std::future::ready(())
    }
}

/// Where a write case's effect shows ([`idempotent_write`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trace {
    /// In the world the family observes: the first run must change it.
    Seen,
    /// In the receipt, which the kernel folds or records, for the reason given: the first run
    /// leaves the observed world as it was, and the two answers' comparison is the check.
    InReceipt(&'static str),
    /// Nowhere the family can see, for the reason given: the law has no teeth for the case,
    /// and the table counts and prints it so.
    Traceless(&'static str),
}

/// A member of an answer that honestly differs between two runs, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Varies {
    /// A JSON pointer into the answer ([`answer`]), such as `/done/native/request`.
    pub pointer: &'static str,
    pub reason: &'static str,
}

/// What the first run of a case is expected to answer, so a row cannot pass on a refusal no
/// one meant to test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// A finished answer: done, checked or stepped; never a failure, an ask or a wait.
    Answers,
    /// A failure, for the reason given: the fake world reaches the verb's success no other
    /// way, or the refusal is the path whose class matters.
    Refuses(&'static str),
}

/// One run's inputs: the arguments, the Operation it runs under, what its first run answers,
/// the members of its answer that vary, the reply to an ask, and a composite's settled
/// children, which its own effect reads.
#[derive(Debug, Clone)]
pub struct Case {
    arguments: Value,
    operation: OperationId,
    expect: Expect,
    varies: Vec<Varies>,
    reply: Option<InteractionReply>,
    children: Vec<ChildOutcome>,
    trace: Trace,
    restart: u32,
}

impl Case {
    /// A case of `arguments`, under the Operation every direct call uses, that answers.
    pub fn new(arguments: Value) -> Self {
        Self {
            arguments,
            operation: direct_operation(),
            expect: Expect::Answers,
            varies: Vec::new(),
            reply: None,
            children: Vec::new(),
            trace: Trace::Seen,
            restart: 0,
        }
    }

    /// The case under `operation`, for a verb that reads its own Operation.
    #[must_use]
    pub fn operation(mut self, operation: OperationId) -> Self {
        self.operation = operation;
        self
    }

    /// The case's first run refuses, for `why`.
    #[must_use]
    pub fn refuses(mut self, why: &'static str) -> Self {
        self.expect = Expect::Refuses(why);
        self
    }

    /// The member at `pointer` of the answer differs between runs, for `reason`.
    #[must_use]
    pub fn varies(mut self, pointer: &'static str, reason: &'static str) -> Self {
        self.varies.push(Varies { pointer, reason });
        self
    }

    /// The person's reply when the step asks.
    #[must_use]
    pub fn reply(mut self, reply: InteractionReply) -> Self {
        self.reply = Some(reply);
        self
    }

    /// A composite's children as they settled, which its own effect reads as the driver
    /// gives them.
    #[must_use]
    pub fn children(mut self, children: Vec<ChildOutcome>) -> Self {
        self.children = children;
        self
    }

    /// A write whose effect is its receipt, for `reason` ([`Trace::InReceipt`]).
    #[must_use]
    pub fn in_receipt(mut self, reason: &'static str) -> Self {
        self.trace = Trace::InReceipt(reason);
        self
    }

    /// A write whose effect the family cannot see, for `reason` ([`Trace::Traceless`]).
    #[must_use]
    pub fn traceless(mut self, reason: &'static str) -> Self {
        self.trace = Trace::Traceless(reason);
        self
    }

    pub fn arguments(&self) -> &Value {
        &self.arguments
    }

    /// How many times the kernel has run the case's effect again: 0 for a first run.
    pub fn restart(&self) -> u32 {
        self.restart
    }

    /// The case as the kernel runs it again: the same Operation, its restart raised by one.
    fn rerun(&self) -> Case {
        Case {
            restart: self.restart + 1,
            ..self.clone()
        }
    }
}

/// The Operation a case runs under unless it names one.
pub fn direct_operation() -> OperationId {
    OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 7)
}

/// A verb's law inputs, one kind for each class, or why it has none.
#[derive(Debug, Clone)]
pub enum Row {
    /// A repeatable read's cases.
    Read(Vec<Case>),
    /// An idempotent write's cases.
    Write(Vec<Case>),
    /// A reconcilable write: its cases are its declaration's interrupted histories.
    Reconcile,
    /// A non-replayable effect: its law is a compile-time fact.
    NonReplayable,
    /// The handler breaks its class on honest code: `row`'s law must fail, and `finding`
    /// says how.
    Known {
        row: Box<Row>,
        finding: &'static str,
    },
}

impl Row {
    /// The class this row's inputs are for.
    fn class(&self) -> EffectClass {
        match self {
            Row::Read(_) => EffectClass::RepeatableRead,
            Row::Write(_) => EffectClass::IdempotentWrite,
            Row::Reconcile => EffectClass::ReconcilableWrite,
            Row::NonReplayable => EffectClass::NonReplayable,
            Row::Known { row, .. } => row.class(),
        }
    }
}

/// A law that does not hold: the verb, the law, and what differed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breach {
    pub verb: String,
    pub law: &'static str,
    pub what: String,
}

impl std::fmt::Display for Breach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} breaks the {} law: {}",
            self.verb, self.law, self.what
        )
    }
}

/// What checking one verb found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Its law held, with teeth, over `runs` runs and lookups, with what it could not check.
    Holds {
        runs: usize,
        note: Option<String>,
    },
    /// Its law held only where it could look: a case's effect leaves no trace the family can
    /// see, for `reason`.
    Traceless {
        runs: usize,
        reason: String,
    },
    /// Non-replayable: the types hold its law.
    CompileTime,
    /// A known breach whose law still fails, with the finding and what the law saw.
    Known {
        finding: &'static str,
        saw: String,
    },
    Breach(Breach),
    /// The row does not fit the verb: a class it was not written for, a known breach whose
    /// law now holds, or a varying member the answer lacks.
    Unfit(String),
}

const READ: &str = "repeatable-read";
const WRITE: &str = "idempotent-write";
const RECONCILE: &str = "reconcilable-write";

/// Runs `decl`'s handler for `case` once, as the driver runs it: its step with `latest`, under
/// the case's Operation and restart count, with its children.
pub async fn step(
    decl: &CapabilityDecl,
    case: &Case,
    latest: Option<&InteractionReply>,
) -> Result<Interacted, EffectError> {
    let handler: &dyn Execute = match &decl.effect {
        Effect::RepeatableRead(h) | Effect::IdempotentWrite(h) | Effect::NonReplayable(h) => {
            h.as_ref()
        }
        Effect::ReconcilableWrite(h) => {
            let h: &dyn Execute = h.as_ref();
            h
        }
    };
    let direct = DirectCall::new(decl, case.operation, case.arguments.clone())
        .map_err(|e| unreachable_call(decl, &e))?
        .restart(case.restart);
    let call = EffectCall {
        children: &case.children,
        ..direct.call()
    };
    handler.interact(call, latest).await
}

/// Runs `decl` for `case` as the driver does: its step, and when it asks, what the person
/// does in `world` and the step again with the case's reply.
pub async fn drive(
    world: &impl World,
    decl: &CapabilityDecl,
    case: &Case,
) -> Result<Interacted, EffectError> {
    let first = step(decl, case, None).await;
    match (&first, &case.reply) {
        (Ok(Interacted::Ask(_)), Some(reply)) => {
            world.answer(decl).await;
            step(decl, case, Some(reply)).await
        }
        _ => first,
    }
}

fn unreachable_call(decl: &CapabilityDecl, why: &str) -> EffectError {
    EffectError::new(
        sw_kernel_types::Code::Failed,
        sw_kernel_types::reason::SW_EFFECT_FAILED,
        format!("the laws could not make a call of {}: {why}", decl.name),
    )
}

/// What the lookup answers for `arguments` under the case's Operation.
async fn lookup(decl: &CapabilityDecl, arguments: &Value) -> Result<Disposition, EffectError> {
    let Effect::ReconcilableWrite(handler) = &decl.effect else {
        return Err(unreachable_call(decl, "it is not a reconcilable write"));
    };
    let direct = DirectCall::new(decl, direct_operation(), arguments.clone())
        .map_err(|e| unreachable_call(decl, &e))?;
    handler.reconcile(direct.call()).await
}

struct Law<'a> {
    verb: &'a str,
    law: &'static str,
}

impl Law<'_> {
    fn breach(&self, what: impl Into<String>) -> Breach {
        Breach {
            verb: self.verb.to_owned(),
            law: self.law,
            what: what.into(),
        }
    }

    /// A breach when the world changed between `before` and `after`.
    fn unchanged(&self, before: &Value, after: &Value, when: &str) -> Result<(), Breach> {
        match difference(before, after) {
            Some(d) => Err(self.breach(format!("{when} changed the world, {d}"))),
            None => Ok(()),
        }
    }

    fn expected(&self, case: &Case, first: &Value) -> Result<(), Verdict> {
        let failed = first.get("error").is_some();
        let open = ["ask", "await"]
            .into_iter()
            .find(|k| first.get(k).is_some());
        match (&case.expect, failed, open) {
            (Expect::Answers, false, None) | (Expect::Refuses(_), true, _) => Ok(()),
            (Expect::Answers, false, Some(open)) => Err(Verdict::Unfit(format!(
                "{} with {} left {} open, which the harness did not drive to its end: {first}",
                self.verb,
                case.arguments,
                if open == "ask" { "an ask" } else { "a wait" }
            ))),
            (Expect::Answers, true, _) => Err(Verdict::Unfit(format!(
                "{} with {} was to answer and failed: {first}",
                self.verb, case.arguments
            ))),
            (Expect::Refuses(why), false, _) => Err(Verdict::Unfit(format!(
                "{} with {} was to refuse ({why}) and answered: {first}",
                self.verb, case.arguments
            ))),
        }
    }
}

/// Two answers with each varying member replaced by its reason where either holds it, or the
/// pointer neither holds. The pointer `""` names the whole answer, for a rerun that honestly
/// answers in another form, such as a check of the work the first run did.
fn masked(
    mut one: Value,
    mut two: Value,
    varies: &[Varies],
) -> Result<(Value, Value), &'static str> {
    for v in varies {
        let mut found = false;
        for answer in [&mut one, &mut two] {
            if let Some(slot) = answer.pointer_mut(v.pointer) {
                *slot = json!(format!("<varies: {}>", v.reason));
                found = true;
            }
        }
        if !found {
            return Err(v.pointer);
        }
    }
    Ok((one, two))
}

/// The repeatable-read law for one case (see the module).
pub async fn repeatable_read(
    world: &impl World,
    decl: &CapabilityDecl,
    case: &Case,
) -> Result<Verdict, Breach> {
    let law = Law {
        verb: decl.name.as_str(),
        law: READ,
    };
    let before = world.observe().await;
    let first = answer(&world.run(decl, case).await);
    let after = world.observe().await;
    law.unchanged(&before, &after, &format!("a run with {}", case.arguments))?;
    let second = answer(&world.run(decl, &case.rerun()).await);
    let again = world.observe().await;
    law.unchanged(&after, &again, "a second run")?;
    if let Err(unfit) = law.expected(case, &first) {
        return Ok(unfit);
    }
    let Ok((one, two)) = masked(first.clone(), second, &case.varies) else {
        return Ok(Verdict::Unfit(format!(
            "{}: a varying member is not in the answer {first}",
            law.verb
        )));
    };
    if let Some(d) = difference(&one, &two) {
        return Err(law.breach(format!(
            "two runs with {} over an unchanged world answered differently, {d}",
            case.arguments
        )));
    }
    Ok(Verdict::Holds {
        runs: 2,
        note: None,
    })
}

/// The idempotent-write law for one case (see the module).
pub async fn idempotent_write(
    world: &impl World,
    decl: &CapabilityDecl,
    case: &Case,
) -> Result<Verdict, Breach> {
    let law = Law {
        verb: decl.name.as_str(),
        law: WRITE,
    };
    let before = world.observe().await;
    let first = answer(&world.run(decl, case).await);
    let once = world.observe().await;
    let second = answer(&world.run(decl, &case.rerun()).await);
    let twice = world.observe().await;
    law.unchanged(
        &once,
        &twice,
        &format!("a second run with {}", case.arguments),
    )?;
    if first.get("error").is_none() && second.get("error").is_some() {
        return Err(law.breach(format!(
            "with {} the second run failed where the first answered: {second}",
            case.arguments
        )));
    }
    if let Err(unfit) = law.expected(case, &first) {
        return Ok(unfit);
    }
    let Ok((one, two)) = masked(first.clone(), second, &case.varies) else {
        return Ok(Verdict::Unfit(format!(
            "{}: a varying member is not in the answer {first}",
            law.verb
        )));
    };
    if let Some(d) = difference(&one, &two) {
        return Err(law.breach(format!(
            "with {} the second run answered otherwise than the first, and the kernel records \
             only the rerun's receipt, {d}",
            case.arguments
        )));
    }
    let traced = difference(&before, &once);
    Ok(match (&case.trace, traced) {
        (Trace::Seen, Some(_)) => Verdict::Holds {
            runs: 2,
            note: None,
        },
        (Trace::InReceipt(reason), None) => Verdict::Holds {
            runs: 2,
            note: Some(format!("its effect is its receipt, compared: {reason}")),
        },
        (Trace::Traceless(reason), None) => Verdict::Traceless {
            runs: 2,
            reason: (*reason).to_owned(),
        },
        (Trace::Seen, None) => Verdict::Unfit(format!(
            "{} with {}: its first run left no trace in the observed world, so a second run \
             compares two equal snapshots: observe its effect, or mark the case in_receipt or \
             traceless with the reason",
            law.verb, case.arguments
        )),
        (Trace::InReceipt(_) | Trace::Traceless(_), Some(d)) => Verdict::Unfit(format!(
            "{} with {} is marked as leaving no trace, and its first run changed the world, \
             {d}: remove the mark",
            law.verb, case.arguments
        )),
    })
}

/// The reconcilable-write law over the declaration's interrupted histories (see the module):
/// first each history whose provider never received the work, then each whose effect ran.
pub async fn reconcilable_write(
    world: &impl World,
    decl: &CapabilityDecl,
) -> Result<Verdict, Breach> {
    let law = Law {
        verb: decl.name.as_str(),
        law: RECONCILE,
    };
    let histories = &decl.recovery.histories;
    if histories.is_empty() {
        return Err(law.breach("it declares no interrupted history"));
    }
    let (nothing, ran): (Vec<_>, Vec<_>) = histories
        .iter()
        .partition(|h| matches!(h.at, Interruption::NothingDone { .. }));
    let mut runs = 0;
    for history in nothing.into_iter().chain(ran) {
        let arguments = &history.arguments;
        if history.at == Interruption::EffectRan {
            let ran = answer(&world.run(decl, &Case::new(arguments.clone())).await);
            runs += 1;
            if ran.get("done").is_none() {
                return Err(law.breach(format!(
                    "the effect of the history {:?} with {arguments} did not run: {ran}",
                    history.of
                )));
            }
        }
        let before = world.observe().await;
        for time in ["first", "second"] {
            let kind = lookup(decl, arguments).await.map(|d| d.kind());
            runs += 1;
            if kind.as_ref().ok() != Some(&history.answers()) {
                return Err(law.breach(format!(
                    "for the history {:?} at {:?} with {arguments}, the {time} lookup answered \
                     {kind:?}, not {:?}",
                    history.of,
                    history.at,
                    history.answers()
                )));
            }
        }
        let after = world.observe().await;
        law.unchanged(
            &before,
            &after,
            &format!("two lookups with {arguments} at {:?}", history.at),
        )?;
    }
    let note = decl
        .recovery
        .cannot_perform
        .map(|why| format!("no effect ran before a lookup: {why}"));
    Ok(Verdict::Holds { runs, note })
}

/// Checks `decl` against `row` in `world`: the law of the declaration's class, over each case.
pub async fn check(world: &impl World, decl: &CapabilityDecl, row: &Row) -> Verdict {
    let class = decl.class();
    let written = row.class();
    if written != class {
        return Verdict::Unfit(format!(
            "{} is {} and its row was written for {}: give it the inputs of its class",
            decl.name,
            class.as_str(),
            written.as_str()
        ));
    }
    match row {
        Row::NonReplayable => Verdict::CompileTime,
        Row::Known { row, finding } => match Box::pin(check(world, decl, row)).await {
            Verdict::Breach(b) => Verdict::Known {
                finding,
                saw: b.what,
            },
            Verdict::Holds { .. } | Verdict::Traceless { .. } => Verdict::Unfit(format!(
                "{}'s known breach no longer breaks its law: close the finding and give it \
                 a plain row ({finding})",
                decl.name
            )),
            other @ (Verdict::CompileTime | Verdict::Known { .. } | Verdict::Unfit(_)) => other,
        },
        Row::Reconcile => reconcilable_write(world, decl)
            .await
            .unwrap_or_else(Verdict::Breach),
        Row::Read(cases) => cases_hold(world, decl, cases, Kind::Read).await,
        Row::Write(cases) => cases_hold(world, decl, cases, Kind::Write).await,
    }
}

enum Kind {
    Read,
    Write,
}

/// The law of `kind` over each of `cases`, stopping at the first that does not hold.
async fn cases_hold(
    world: &impl World,
    decl: &CapabilityDecl,
    cases: &[Case],
    kind: Kind,
) -> Verdict {
    if cases.is_empty() {
        return Verdict::Unfit(format!("{}'s row has no case", decl.name));
    }
    let mut runs = 0;
    let mut traceless = Vec::new();
    let mut notes = Vec::new();
    for case in cases {
        let verdict = match kind {
            Kind::Read => repeatable_read(world, decl, case).await,
            Kind::Write => idempotent_write(world, decl, case).await,
        };
        match verdict {
            Ok(Verdict::Holds { runs: n, note }) => {
                runs += n;
                notes.extend(note);
            }
            Ok(Verdict::Traceless { runs: n, reason }) => {
                runs += n;
                traceless.push(reason);
            }
            Ok(other) => return other,
            Err(b) => return Verdict::Breach(b),
        }
    }
    if traceless.is_empty() {
        Verdict::Holds {
            runs,
            note: (!notes.is_empty()).then(|| notes.join("; ")),
        }
    } else {
        Verdict::Traceless {
            runs,
            reason: traceless.join("; "),
        }
    }
}
