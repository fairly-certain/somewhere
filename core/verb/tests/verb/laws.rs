//! The class laws on tiny verbs of each class over a world of one list: each law holds for a
//! verb that keeps its class, and fails, naming the verb and the law, for one that breaks it:
//! a read that writes, a read whose answers differ, a write that appends on its second run, a
//! write that fails where it answered, a lookup that performs the effect, and a lookup that
//! answers absent after the effect ran. The table refuses a registered verb with no row, a row
//! with no verb, a row of another class and a known breach whose law holds.

use std::future::Future;
use std::marker::PhantomData;
use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel::{
    CapabilityDecl, Code, DispositionKind, EffectCall, EffectError, Observation, ProviderClass,
};
use sw_verb::laws::{self, Case, Row, Table, Verdict};
use sw_verb::schemars::JsonSchema;
use sw_verb::{
    AfterEffect, Class, Described, IdempotentWrite, NonReplayable, Plain, Ran, ReconcilableWrite,
    Reconcile, Reconciled, Recovery, RepeatableRead, Unreadable, Verb, complete, declare,
};

fn now<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the future was not ready"),
    }
}

#[derive(Debug, thiserror::Error)]
enum Failure {
    #[error("the arguments do not read: {0}")]
    Unreadable(#[from] Unreadable),
    #[error("{0} is there already")]
    There(String),
}

impl From<Failure> for EffectError {
    fn from(failure: Failure) -> Self {
        EffectError::new(
            Code::Failed,
            sw_kernel::reason::SW_EFFECT_FAILED,
            failure.to_string(),
        )
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
struct Input {
    item: String,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
struct Output {
    #[schemars(schema_with = "sw_verb::schema::string")]
    said: String,
}

/// The world: a list of items, and a counter no observation sees.
#[derive(Debug, Default, Clone)]
struct World {
    items: Arc<Mutex<Vec<String>>>,
    hidden: Arc<AtomicU32>,
    /// The restart count of the last call, as the kernel numbers a rerun.
    restart: Arc<AtomicU32>,
}

impl World {
    fn items(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.items.lock().expect("the items")
    }
}

impl laws::World for World {
    async fn observe(&self) -> Value {
        json!(*self.items())
    }
}

/// What a tiny verb does, and its name and class.
trait Act: Send + Sync + 'static {
    const NAME: &'static str;
    type Class: Class;
    fn act(world: &World, item: &str) -> Result<String, Failure>;
}

struct Tiny<A> {
    world: World,
    act: PhantomData<fn() -> A>,
}

impl<A: Act> Verb for Tiny<A> {
    const NAME: &'static str = A::NAME;
    type Input = Input;
    type Output = Output;
    type Class = A::Class;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new("A tiny verb.", "A test of the laws.")
    }

    async fn run(&self, input: Input, call: EffectCall<'_>) -> Result<Ran<Output>, Failure> {
        self.world
            .restart
            .store(call.attempt.restart.get(), Ordering::SeqCst);
        let said = A::act(&self.world, &input.item)?;
        Ok(Ran::new(Output { said }, json!({}), "Done."))
    }
}

macro_rules! act {
    ($ty:ident, $name:literal, $class:ty, |$w:ident, $item:ident| $body:expr) => {
        struct $ty;
        impl Act for $ty {
            const NAME: &'static str = $name;
            type Class = $class;
            fn act($w: &World, $item: &str) -> Result<String, Failure> {
                $body
            }
        }
    };
}

act!(Lists, "test.list.v1", RepeatableRead, |w, _i| Ok(w
    .items()
    .join(",")));
act!(
    ListsAndNotes,
    "test.list-notes.v1",
    RepeatableRead,
    |w, _i| {
        w.items().push("read".into());
        Ok(String::new())
    }
);
act!(Counts, "test.count.v1", RepeatableRead, |w, _i| {
    Ok(w.hidden.fetch_add(1, Ordering::SeqCst).to_string())
});
act!(Puts, "test.put.v1", IdempotentWrite, |w, item| {
    let mut items = w.items();
    if !items.iter().any(|i| i == item) {
        items.push(item.to_owned());
    }
    Ok(item.to_owned())
});
act!(Appends, "test.append.v1", IdempotentWrite, |w, item| {
    w.items().push(item.to_owned());
    Ok(item.to_owned())
});
act!(PutsOnce, "test.put-once.v1", IdempotentWrite, |w, item| {
    let mut items = w.items();
    if items.iter().any(|i| i == item) {
        return Err(Failure::There(item.to_owned()));
    }
    items.push(item.to_owned());
    Ok(item.to_owned())
});
act!(Touches, "test.touch.v1", IdempotentWrite, |_w, item| Ok(
    item.to_owned()
));
act!(
    Restarted,
    "test.restarted.v1",
    IdempotentWrite,
    |w, item| {
        w.items().push(item.to_owned());
        w.items().dedup();
        Ok(w.restart.load(Ordering::SeqCst).to_string())
    }
);
act!(Sends, "test.send.v1", NonReplayable, |w, item| {
    w.items().push(item.to_owned());
    Ok(item.to_owned())
});
act!(Makes, "test.make.v1", ReconcilableWrite, |w, item| {
    w.items().push(item.to_owned());
    Ok(item.to_owned())
});
act!(
    MakesAndLooksByMaking,
    "test.make-touch.v1",
    ReconcilableWrite,
    |w, item| {
        w.items().push(item.to_owned());
        Ok(item.to_owned())
    }
);
act!(
    MakesAndForgets,
    "test.make-forget.v1",
    ReconcilableWrite,
    |w, item| {
        w.items().push(item.to_owned());
        Ok(item.to_owned())
    }
);

/// How a reconcilable tiny verb looks an attempt up.
trait Lookup: Act<Class = ReconcilableWrite> {
    fn look(world: &World, item: &str) -> bool;
}

/// Completed when the item is there.
impl Lookup for Makes {
    fn look(world: &World, item: &str) -> bool {
        world.items().iter().any(|i| i == item)
    }
}

/// Completed when the item is there, after the lookup made it: the lookup performs the
/// effect.
impl Lookup for MakesAndLooksByMaking {
    fn look(world: &World, item: &str) -> bool {
        let there = world.items().iter().any(|i| i == item);
        world.items().push(format!("looked for {item}"));
        there
    }
}

/// Never completed.
impl Lookup for MakesAndForgets {
    fn look(_: &World, _: &str) -> bool {
        false
    }
}

impl<A: Lookup> Reconcile for Tiny<A> {
    async fn reconcile(
        &self,
        input: Input,
        _: EffectCall<'_>,
    ) -> Result<Reconciled<Output>, Failure> {
        let observation = Observation {
            provider: "tiny".into(),
            native: json!({"item": input.item}),
        };
        Ok(if A::look(&self.world, &input.item) {
            let said = input.item.clone();
            Reconciled::Completed {
                ran: Ran::new(Output { said }, json!({}), "Done."),
                observation,
            }
        } else {
            Reconciled::absent(observation, "listing-1")
        })
    }

    fn provider_class(&self, _: &Value) -> ProviderClass {
        ProviderClass::EvidenceOnly
    }
}

fn tiny<A>(world: &World) -> Tiny<A> {
    Tiny {
        world: world.clone(),
        act: PhantomData,
    }
}

fn plain<A: Act>(world: &World) -> CapabilityDecl
where
    A::Class: sw_verb::NoHistory,
{
    complete(declare(tiny::<A>(world), "tiny")).expect("a declaration")
}

fn reconcilable<A: Lookup>(world: &World) -> CapabilityDecl {
    let input = |item: &str| Input { item: item.into() };
    let recovery = Recovery::new(
        0,
        &input("never"),
        DispositionKind::Absent,
        AfterEffect::Ran(input("made")),
    );
    complete(declare(tiny::<A>(world), "tiny").recovery(recovery)).expect("a declaration")
}

fn case() -> Case {
    Case::new(json!({"item": "a"}))
}

fn verdict(world: &World, decl: &CapabilityDecl, row: Row) -> Verdict {
    now(laws::check(world, decl, &row))
}

/// The breach `verdict` holds, as text: the verb, the law and what differed.
fn breach(verdict: Verdict) -> String {
    match verdict {
        Verdict::Breach(b) => b.to_string(),
        other => panic!("no breach: {other:?}"),
    }
}

#[test]
fn a_read_that_reads_holds() {
    let world = World::default();
    world.items().push("x".into());
    let decl = plain::<Lists>(&world);
    assert!(matches!(
        verdict(&world, &decl, Row::Read(vec![case()])),
        Verdict::Holds { runs: 2, .. }
    ));
}

#[test]
fn a_read_that_writes_breaks_its_law() {
    let world = World::default();
    let decl = plain::<ListsAndNotes>(&world);
    let text = breach(verdict(&world, &decl, Row::Read(vec![case()])));
    assert!(
        text.starts_with("test.list-notes.v1 breaks the repeatable-read law: a run with"),
        "{text}"
    );
    assert!(
        text.contains(
            "changed the world, at /: 0 members then 1, losing [] and gaining [\"read\"]"
        ),
        "{text}"
    );
}

#[test]
fn a_read_whose_answers_differ_breaks_its_law_unless_the_member_is_named() {
    let world = World::default();
    let decl = plain::<Counts>(&world);
    let text = breach(verdict(&world, &decl, Row::Read(vec![case()])));
    assert!(
        text.contains("repeatable-read law: two runs with {\"item\":\"a\"} over an unchanged world answered differently, at /done/output/said: \"0\" then \"1\""),
        "{text}"
    );
    let named = case().varies("/done/output/said", "a count of the reads");
    assert!(matches!(
        verdict(&world, &decl, Row::Read(vec![named])),
        Verdict::Holds { .. }
    ));
    let stale = case().varies("/done/output/nothing", "a member it lacks");
    assert!(matches!(
        verdict(&world, &decl, Row::Read(vec![stale])),
        Verdict::Unfit(_)
    ));
}

#[test]
fn a_write_that_converges_holds() {
    let world = World::default();
    let decl = plain::<Puts>(&world);
    assert!(matches!(
        verdict(&world, &decl, Row::Write(vec![case()])),
        Verdict::Holds { .. }
    ));
    assert_eq!(*world.items(), ["a"]);
}

#[test]
fn a_write_that_appends_on_its_second_run_breaks_its_law() {
    let world = World::default();
    let decl = plain::<Appends>(&world);
    let text = breach(verdict(&world, &decl, Row::Write(vec![case()])));
    assert!(
        text.starts_with("test.append.v1 breaks the idempotent-write law: a second run with {\"item\":\"a\"} changed the world, at /: 1 members then 2, losing [] and gaining [\"a\"]"),
        "{text}"
    );
}

#[test]
fn a_write_that_fails_where_it_answered_breaks_its_law() {
    let world = World::default();
    let decl = plain::<PutsOnce>(&world);
    let text = breach(verdict(&world, &decl, Row::Write(vec![case()])));
    assert!(
        text.contains("idempotent-write law: with {\"item\":\"a\"} the second run failed where the first answered"),
        "{text}"
    );
}

#[test]
fn a_case_that_does_not_answer_as_its_row_says_is_unfit() {
    let world = World::default();
    let decl = plain::<Puts>(&world);
    let refused = case().refuses("a test");
    let Verdict::Unfit(why) = verdict(&world, &decl, Row::Write(vec![refused])) else {
        panic!("not unfit");
    };
    assert!(why.contains("was to refuse (a test) and answered"), "{why}");
}

#[test]
fn a_lookup_that_answers_from_the_world_holds() {
    let world = World::default();
    let decl = reconcilable::<Makes>(&world);
    assert!(matches!(
        verdict(&world, &decl, Row::Reconcile),
        Verdict::Holds {
            runs: 5,
            note: None
        }
    ));
}

#[test]
fn a_lookup_that_performs_the_effect_breaks_its_law() {
    let world = World::default();
    let decl = reconcilable::<MakesAndLooksByMaking>(&world);
    let text = breach(verdict(&world, &decl, Row::Reconcile));
    assert!(
        text.starts_with("test.make-touch.v1 breaks the reconcilable-write law: two lookups with {\"item\":\"never\"} at NothingDone { answers: Absent } changed the world, at /: 0 members then 2, losing [] and gaining [\"looked for never\",\"looked for never\"]"),
        "{text}"
    );
}

#[test]
fn a_lookup_that_answers_absent_after_the_effect_ran_breaks_its_law() {
    let world = World::default();
    let decl = reconcilable::<MakesAndForgets>(&world);
    let text = breach(verdict(&world, &decl, Row::Reconcile));
    assert!(
        text.contains("reconcilable-write law: for the history Own { semantic: 0 } at EffectRan with {\"item\":\"made\"}, the first lookup answered Ok(Absent), not Completed"),
        "{text}"
    );
}

#[test]
fn a_non_replayable_verb_is_a_compile_time_fact() {
    let world = World::default();
    let decl = plain::<Sends>(&world);
    assert_eq!(
        verdict(&world, &decl, Row::NonReplayable),
        Verdict::CompileTime
    );
}

#[test]
fn a_row_written_for_another_class_is_unfit() {
    let world = World::default();
    let decl = plain::<Puts>(&world);
    let Verdict::Unfit(why) = verdict(&world, &decl, Row::Read(vec![case()])) else {
        panic!("not unfit");
    };
    assert_eq!(
        why,
        "test.put.v1 is idempotent_write and its row was written for repeatable_read: give it the inputs of its class"
    );
}

#[test]
fn a_known_breach_must_still_break_its_law() {
    let world = World::default();
    let appends = plain::<Appends>(&world);
    let known = |row| Row::Known {
        row: Box::new(row),
        finding: "it appends",
    };
    assert!(matches!(
        verdict(&world, &appends, known(Row::Write(vec![case()]))),
        Verdict::Known {
            finding: "it appends",
            ..
        }
    ));
    let puts = plain::<Puts>(&world);
    assert!(matches!(
        verdict(&world, &puts, known(Row::Write(vec![case()]))),
        Verdict::Unfit(_)
    ));
}

#[test]
fn the_table_refuses_a_verb_with_no_row_and_a_row_with_no_verb() {
    let world = World::default();
    let decl = plain::<Puts>(&world);
    let mut table = Table::new(
        "tiny",
        ["test.put.v1", "test.list.v1"],
        ["test.put.v1", "test.gone.v1"],
    );
    now(table.check(&world, &decl, &Row::Write(vec![case()])));
    let failure = table.finish().expect_err("the table fails");
    assert!(
        failure.contains("test.list.v1 is registered and has no row"),
        "{failure}"
    );
    assert!(
        failure.contains("test.gone.v1 has a row and is not registered"),
        "{failure}"
    );
    assert!(
        failure.contains("test.gone.v1's row was checked 0 times, not once"),
        "{failure}"
    );
}

#[test]
fn the_table_counts_each_verdict() {
    let world = World::default();
    let mut table = Table::new(
        "tiny",
        ["test.put.v1", "test.send.v1", "test.touch.v1"],
        ["test.put.v1", "test.send.v1", "test.touch.v1"],
    );
    now(table.check(&world, &plain::<Puts>(&world), &Row::Write(vec![case()])));
    now(table.check(&world, &plain::<Sends>(&world), &Row::NonReplayable));
    let traceless = Row::Write(vec![case().traceless("the test's touch keeps nothing")]);
    now(table.check(&world, &plain::<Touches>(&world), &traceless));
    let report = table.finish().expect("the table holds");
    assert!(
        report.contains("test.touch.v1 (idempotent_write): TRACELESS over 2 runs, the law has no teeth: the test's touch keeps nothing"),
        "{report}"
    );
    assert!(
        report.ends_with("3 registered {\"idempotent_write\": 2, \"non_replayable\": 1}: 1 hold with teeth, 1 compile-time, 1 traceless, 0 known breaches\n"),
        "{report}"
    );
}

#[test]
fn a_write_that_leaves_no_trace_must_say_so_and_a_mark_cannot_rot() {
    let world = World::default();
    let touch = plain::<Touches>(&world);
    let Verdict::Unfit(why) = verdict(&world, &touch, Row::Write(vec![case()])) else {
        panic!("not unfit");
    };
    assert!(
        why.contains("its first run left no trace in the observed world"),
        "{why}"
    );
    let receipt = case().in_receipt("the test's touch answers with what it touched");
    assert!(matches!(
        verdict(&world, &touch, Row::Write(vec![receipt])),
        Verdict::Holds { note: Some(_), .. }
    ));
    let puts = plain::<Puts>(&world);
    let marked = case().traceless("it is said to keep nothing");
    let Verdict::Unfit(why) = verdict(&world, &puts, Row::Write(vec![marked])) else {
        panic!("not unfit");
    };
    assert!(
        why.contains("is marked as leaving no trace, and its first run changed the world"),
        "{why}"
    );
}

#[test]
fn a_rerun_carries_the_raised_restart_and_answers_as_the_first_run() {
    let world = World::default();
    let decl = plain::<Restarted>(&world);
    let text = breach(verdict(&world, &decl, Row::Write(vec![case()])));
    assert!(
        text.contains("idempotent-write law: with {\"item\":\"a\"} the second run answered otherwise than the first, and the kernel records only the rerun's receipt, at /done/output/said: \"0\" then \"1\""),
        "{text}"
    );
}

/// A world whose every run is left waiting.
struct Waits(World);

impl laws::World for Waits {
    async fn observe(&self) -> Value {
        laws::World::observe(&self.0).await
    }

    async fn run(
        &self,
        _: &CapabilityDecl,
        _: &Case,
    ) -> Result<sw_kernel::Interacted, EffectError> {
        let until = jiff::Timestamp::UNIX_EPOCH;
        Ok(sw_kernel::Interacted::Await(sw_kernel::Await {
            on: sw_kernel::WaitSubject::Time(until),
            until,
            purpose: None,
        }))
    }
}

#[test]
fn a_run_left_waiting_has_not_answered() {
    let world = Waits(World::default());
    let decl = plain::<Lists>(&world.0);
    let Verdict::Unfit(why) = now(laws::check(&world, &decl, &Row::Read(vec![case()]))) else {
        panic!("not unfit");
    };
    assert!(why.contains("left a wait open"), "{why}");
}
