//! Every failure the compute family raises, as its handlers raise it today: for each site the
//! code, the reason, the message, the chain and the retry flag (development-loop-plan.md,
//! "Phase 5"). The handlers are the registry's own, driven directly with an effect call,
//! first before the daemon opens and then over core's real driver loop with an in-test
//! inventory read, with the receipt of each success on the way, so an output's value is held
//! too. An Operation's ID and the daemon's are written as placeholders. The table is
//! tests/failures.json; `SOMEWHERE_SCHEMA_BLESS=1` rewrites it, and a conversion never does.
use crate::world;

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::{Composition, CoreError, Daemon, DriverConfig, Open, Started, driver};
use sw_kernel::{
    CapabilityName, Effect, EffectError, IntentKey, Interacted, KernelConfig, OperationId, RngIds,
};
use sw_kernel::{OperationIntent, Reverse, TerminalKind, Undone};
use sw_verb::snapshot::DirectCall;
use world::{accepted, composition, intent, policy, rows, settled, until, whole};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

fn snapshot_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/failures.json")
}

/// What a handler of the registry answers when the kernel's driver calls it.
async fn call(
    composition: &Composition,
    capability: &str,
    operation: OperationId,
    arguments: Value,
) -> Result<Interacted, EffectError> {
    let decl = composition
        .registry
        .get(&CapabilityName::new(capability).expect("a name"))
        .expect("registered")
        .clone();
    let handler = match &decl.effect {
        Effect::RepeatableRead(h) | Effect::IdempotentWrite(h) | Effect::NonReplayable(h) => {
            h.clone()
        }
        Effect::ReconcilableWrite(_) => panic!("the family has no reconcilable write"),
    };
    // The call the kernel's driver makes: its provider is the declaration's instance for the
    // arguments, else its provider, so each receipt's provider below is the code's answer.
    let direct = DirectCall::new(&decl, operation, arguments).expect("a call");
    // A handler that awaits the daemon would hang a direct call: the bound fails it instead.
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the handler's answer to a direct call
    tokio::time::timeout(
        Duration::from_secs(60),
        handler.interact(direct.call(), None),
    )
    .await
    .expect("the handler answers within a minute")
}

/// An Operation no store holds.
fn nobody() -> OperationId {
    OperationId::from_parts(Timestamp::UNIX_EPOCH, 7)
}

/// What each case answered: an error whole, or a receipt's output, native answer and summary.
struct Seen<'c>(&'c Composition, Vec<Value>);

impl Seen<'_> {
    async fn answer(&mut self, case: &str, cap: &str, op: OperationId, args: Value) {
        match call(self.0, cap, op, args).await {
            Err(error) => self.1.push(json!({"case": case, "error": error})),
            Ok(Interacted::Done(r)) => self.1.push(json!({"case": case, "receipt": {
                "provider": r.provider, "output": r.output, "native": r.native, "summary": r.summary,
                "resource_generation": r.resource_generation,
            }})),
            Ok(other) => panic!("{case}: neither a failure nor a receipt, {other:?}"),
        }
    }

    async fn fail(&mut self, case: &str, cap: &str, op: OperationId, args: Value) {
        self.answer(case, cap, op, args).await;
        assert!(
            self.1.last().is_some_and(|v| v.get("error").is_some()),
            "{case}: no failure"
        );
    }

    async fn got(&mut self, case: &str, cap: &str, op: OperationId, args: Value) {
        self.answer(case, cap, op, args).await;
        assert!(
            self.1.last().is_some_and(|v| v.get("receipt").is_some()),
            "{case}: no receipt"
        );
    }
}

/// A daemon's error as a client reads it: a refusal whole, or its own failure.
fn error_of(error: &CoreError) -> Value {
    match error {
        CoreError::Refused(refusal) => json!({"refused": refusal}),
        CoreError::Failed { reason, message } => {
            json!({"failed": {"reason": reason, "message": message}})
        }
    }
}

impl Seen<'_> {
    /// What `POST /v1/placements/plan` answers, through the planner the family registers.
    async fn route(&mut self, case: &str, daemon: &Daemon, requirements: Value) {
        match daemon.plan_placement(requirements).await {
            Ok(plan) => self.1.push(json!({"case": case, "route": plan})),
            Err(e) => self
                .1
                .push(json!({"case": case, "route_error": error_of(&e)})),
        }
    }

    /// What the apply's compensation, `release_of`, makes of an apply that ended `state`.
    fn reverse(&mut self, case: &str, state: TerminalKind, arguments: Value) {
        let decl = self
            .0
            .registry
            .get(&CapabilityName::new("placement.apply.v1").expect("a name"))
            .expect("registered");
        let compensation = decl.compensation.as_ref().expect("the apply's undo");
        let output = Map::new();
        let undone = Undone {
            operation: nobody(),
            arguments: &arguments,
            state,
            summary: "",
            output: &output,
            children: &[],
        };
        let reversed = match (compensation.reverse)(&undone) {
            Ok(Reverse::With(arguments)) => json!({"with": arguments}),
            Ok(Reverse::NoEffect(why)) => json!({"no_effect": why}),
            Err(why) => json!({"error": why}),
        };
        self.1.push(json!({"case": case, "capability": compensation.capability.as_str(), "reverse": reversed}));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_and_receipt_is_the_table() {
    let composition = composition();
    let mut seen = Seen(&composition, Vec::new());
    let no = nobody();
    let (observe, plan, apply, release) = (
        "providers.observe.v1",
        "placement.plan.v1",
        "placement.apply.v1",
        "placement.release.v1",
    );
    let placed = json!({
        "owner": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
        "instance": "local",
        "memory_mib": 2048,
        "requirements": {"memory_mib": 2048},
        "configuration": "sha256:00",
        "resource_generation": 0,
        "plan_digest": "sha256:00",
        "expires": "2026-11-08T12:02:00Z"
    });
    let with = |member: &str, value: Value| {
        let mut changed = placed.clone();
        changed[member] = value;
        changed
    };
    let mut missing = placed.clone();
    missing.as_object_mut().map(|m| m.remove("plan_digest"));
    // Before the daemon opens.
    let early = [
        ("observe, no daemon", observe, json!({})),
        ("observe, members it ignores", observe, json!({"x": 1})),
        ("observe, a sequence", observe, json!([])),
        ("plan, no daemon", plan, json!({"memory_mib": 2048})),
        (
            "plan, unreadable before the daemon",
            plan,
            json!({"memory_mib": 0}),
        ),
        ("plan, a sequence before the daemon", plan, json!([])),
        ("apply, no daemon", apply, placed.clone()),
        ("apply, missing member", apply, missing),
        ("apply, unknown member", apply, with("extra", json!(1))),
        (
            "apply, wrong type",
            apply,
            with("memory_mib", json!("2048")),
        ),
        (
            "apply, negative generation",
            apply,
            with("resource_generation", json!(-1)),
        ),
        (
            "apply, bad expiry",
            apply,
            with("expires", json!("tomorrow")),
        ),
        (
            "apply, unreadable requirements",
            apply,
            with("requirements", json!({"memory_mib": 1, "colour": "blue"})),
        ),
        ("apply, short sequence", apply, json!(["dmn_x", "local"])),
        ("apply, not an object", apply, json!("placement")),
        (
            "release, missing member",
            release,
            json!({"instance": "local"}),
        ),
        (
            "release, wrong type",
            release,
            json!({"instance": 1, "placement": "op_x"}),
        ),
        ("release, a sequence", release, json!(["local", "op_x"])),
        (
            "release, no daemon",
            release,
            json!({"instance": "local", "placement": "op_x"}),
        ),
        (
            "release, members it ignores",
            release,
            json!({"instance": "local", "placement": "op_x", "owner": 7, "x": 1}),
        ),
    ];
    for (case, capability, arguments) in early {
        seen.fail(case, capability, no, arguments).await;
    }

    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(43)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let d = &daemon;
    let here = d.info().id.to_string();

    // Open, before any providers read.
    seen.got("observe, before any inventory", observe, no, json!({}))
        .await;
    seen.got(
        "plan, no providers read",
        plan,
        no,
        json!({"memory_mib": 2048}),
    )
    .await;
    let unreadable = [
        ("plan, zero memory", json!({"memory_mib": 0})),
        ("plan, no memory", json!({})),
        (
            "plan, unknown member",
            json!({"memory_mib": 1, "colour": "blue"}),
        ),
        (
            "plan, unknown architecture",
            json!({"memory_mib": 1, "architecture": "riscv64"}),
        ),
        (
            "plan, unknown isolation",
            json!({"memory_mib": 1, "isolation": "jail"}),
        ),
        (
            "plan, unknown locality",
            json!({"memory_mib": 1, "locality": "elsewhere"}),
        ),
        (
            "plan, negative budget",
            json!({"memory_mib": 1, "budget_per_hour": -1.0}),
        ),
        (
            "plan, not a capability",
            json!({"memory_mib": 1, "capabilities": ["start"]}),
        ),
        ("plan, a sequence", json!([2048])),
        ("plan, null", Value::Null),
    ];
    for (case, arguments) in unreadable {
        seen.fail(case, plan, no, arguments).await;
    }

    for instance in ["local", "spare"] {
        let key = format!("inventory-{instance}");
        let args = json!({"instance": instance});
        let read = accepted(d, intent(&key, "inventory.observe.v1", args)).await;
        settled(d, read).await;
    }
    seen.got("observe, after the inventory", observe, no, json!({}))
        .await;
    // The providers read recurs, so it never settles: its first read is what is waited for.
    let providers = accepted(d, intent("providers", observe, json!({}))).await;
    until(d, "the providers View fills", || async {
        rows(d, "providers").await.len() == 2
    })
    .await;

    seen.got("plan, two instances", plan, no, json!({"memory_mib": 2048}))
        .await;
    seen.got(
        "plan, every member",
        plan,
        no,
        json!({
            "memory_mib": 1024, "architecture": "arm64", "persistence": "persistent",
            "isolation": "microvm", "capabilities": ["machine.start.v1"],
            "providers": ["local", "test"], "locality": "local", "budget_per_hour": 0.5
        }),
    )
    .await;
    seen.got("plan, nothing fits", plan, no, json!({"memory_mib": 65536}))
        .await;
    let planned = d
        .plan_placement(json!({"memory_mib": 2048}))
        .await
        .expect("a plan");
    let fresh = planned["apply"].clone();
    let changed = |member: &str, value: Value| {
        let mut changed = fresh.clone();
        changed[member] = value;
        changed
    };
    seen.fail(
        "apply, expired",
        apply,
        no,
        changed("expires", json!("2026-11-08T08:00:00Z")),
    )
    .await;
    seen.fail(
        "apply, another owner",
        apply,
        no,
        changed("owner", json!("dmn_01JBQ8K3N2Z5X7Y9W1V385T7R0")),
    )
    .await;
    seen.fail(
        "apply, no instance",
        apply,
        no,
        changed("instance", json!("nope")),
    )
    .await;
    seen.fail(
        "apply, configuration moved",
        apply,
        no,
        changed("configuration", json!("sha256:00")),
    )
    .await;
    seen.fail(
        "apply, generation moved",
        apply,
        no,
        changed("resource_generation", json!(5)),
    )
    .await;
    seen.fail(
        "apply, no longer fits",
        apply,
        no,
        changed("memory_mib", json!(4096)),
    )
    .await;
    let mut spare = fresh.clone();
    spare["instance"] = json!("spare");
    spare["configuration"] = rows(d, "providers").await[1]["configuration"].clone();
    seen.fail("apply, capacity unknown", apply, no, spare).await;
    seen.got("apply, admitted directly", apply, no, fresh.clone())
        .await;

    // An apply through the driver, folded into the placements View.
    let admitted = accepted(d, intent("apply", apply, fresh.clone())).await;
    let result = settled(d, admitted).await.result.expect("a result");
    seen.1.push(json!({"case": "apply, settled", "result": {"output": result.output, "summary": result.summary, "error": result.error}}));
    seen.got(
        "apply, the same apply again",
        apply,
        admitted,
        fresh.clone(),
    )
    .await;
    seen.fail("apply, the plan read before it", apply, no, fresh.clone())
        .await;
    seen.got(
        "plan, after the apply",
        plan,
        no,
        json!({"memory_mib": 512}),
    )
    .await;

    let held = json!({"instance": "local", "placement": admitted.to_string()});
    let mut elsewhere = held.clone();
    elsewhere["owner"] = json!("dmn_01JBQ8K3N2Z5X7Y9W1V385T7R0");
    seen.fail("release, another owner", release, no, elsewhere)
        .await;
    seen.fail(
        "release, no instance",
        release,
        no,
        json!({"instance": "nope", "placement": admitted.to_string()}),
    )
    .await;
    seen.got(
        "release, nothing held",
        release,
        no,
        json!({"instance": "spare", "placement": "op_nothing"}),
    )
    .await;
    let mut own = held.clone();
    own["owner"] = json!(here);
    seen.got("release, held, naming this daemon", release, no, own)
        .await;
    seen.got("release, held", release, no, held.clone()).await;
    let released = accepted(d, intent("release", release, held.clone())).await;
    let result = settled(d, released).await.result.expect("a result");
    seen.1.push(json!({"case": "release, settled", "result": {"output": result.output, "summary": result.summary, "error": result.error}}));
    seen.got("release, already released", release, no, held.clone())
        .await;
    // Wait for the release-triggered recurring providers.observe.v1 read to fold generation 2
    // so the subsequent direct observe deterministically sees an unchanged snapshot.
    until(
        d,
        "the providers View folds the released generation",
        || async {
            rows(d, "providers")
                .await
                .iter()
                .any(|r| r["instance"] == "local" && r["capacity"]["generation"] == 2)
        },
    )
    .await;
    seen.got("observe, after a release", observe, no, json!({}))
        .await;

    // Added after the conversion's review, from main's code as well (each row appended, so
    // every row above is as it was): the plan route, the pool View's free members and the
    // apply's undo.
    let route = [
        ("route, two instances", json!({"memory_mib": 2048})),
        ("route, nothing fits", json!({"memory_mib": 65536})),
        ("route, zero memory", json!({"memory_mib": 0})),
        (
            "route, unknown member",
            json!({"memory_mib": 1, "colour": "blue"}),
        ),
        (
            "route, negative budget",
            json!({"memory_mib": 1, "budget_per_hour": -1.0}),
        ),
        (
            "route, not a capability",
            json!({"memory_mib": 1, "capabilities": ["start"]}),
        ),
        ("route, a sequence", json!([2048])),
        ("route, null", Value::Null),
    ];
    for (case, requirements) in route {
        seen.route(case, d, requirements).await;
    }
    let member = |pool: &str, machine: Option<&str>, instance: &str, state: &str| {
        let mut row = json!({"key": format!("{pool}/{instance}/{state}"), "kind": "member", "pool": pool, "instance": instance, "state": state});
        if let Some(machine) = machine {
            row["machine"] = json!(machine);
        }
        row
    };
    let rows = json!([
        {"key": "eval", "kind": "pool", "pool": "eval"},
        member("eval", Some("test/eval-1"), "spare", "free"),
        member("eval", Some("test/eval-2"), "local", "leased"),
        member("eval", None, "local", "free"),
        member("eval", Some("test/eval-3"), "local", "free"),
    ]);
    let read = accepted(d, intent("pool", "pool.observe.v1", json!({"rows": rows}))).await;
    settled(d, read).await;
    seen.got(
        "plan, a free pool member",
        plan,
        no,
        json!({"memory_mib": 1024}),
    )
    .await;
    seen.route("route, a free pool member", d, json!({"memory_mib": 1024}))
        .await;
    seen.got(
        "plan, no member fits",
        plan,
        no,
        json!({"memory_mib": 65536}),
    )
    .await;
    let applied = json!({"owner": here, "instance": "local", "memory_mib": 2048});
    for (case, state) in [
        ("undo, succeeded", TerminalKind::Succeeded),
        ("undo, failed", TerminalKind::Failed),
        ("undo, cancelled", TerminalKind::Cancelled),
        ("undo, faulted", TerminalKind::Faulted),
        ("undo, outcome unknown", TerminalKind::OutcomeUnknown),
    ] {
        seen.reverse(case, state, applied.clone());
    }
    seen.reverse(
        "undo, succeeded, no members",
        TerminalKind::Succeeded,
        json!({}),
    );
    let mut late = fresh.clone();
    late["expires"] = json!("2026-11-08T08:00:00Z");
    let refused = accepted(d, intent("apply-late", apply, late)).await;
    let result = settled(d, refused).await.result.expect("a result");
    seen.1.push(json!({"case": "apply, refused through the driver", "result": {"output": result.output, "summary": result.summary, "error": result.error}}));
    let undo = OperationIntent::Undo {
        key: IntentKey::new("undo-late").expect("a key"),
    };
    let answered = match d
        .deliver(refused, undo, "example@gate".parse().expect("a principal"))
        .await
    {
        Ok(submitted) => json!({"submitted": format!("{submitted:?}")}),
        Err(e) => json!({"error": error_of(&e)}),
    };
    seen.1
        .push(json!({"case": "undo of a refused apply, delivered", "answer": answered}));

    let _ = providers;
    daemon.stop();
    thread.join().expect("the driver ends");
    let gone = daemon
        .view(whole("placements"))
        .await
        .expect_err("the daemon is gone")
        .to_string();
    seen.fail("observe, daemon gone", observe, no, json!({}))
        .await;
    seen.fail("plan, daemon gone", plan, no, json!({"memory_mib": 2048}))
        .await;
    seen.fail("apply, daemon gone", apply, no, fresh).await;
    seen.fail("release, daemon gone", release, no, held).await;
    seen.route("route, daemon gone", &daemon, json!({"memory_mib": 2048}))
        .await;

    let mut text = serde_json::to_string_pretty(&Value::Array(seen.1)).expect("the table");
    text.push('\n');
    let mut names: Vec<(String, String)> = vec![
        (admitted.to_string(), "{APPLY}".to_owned()),
        (released.to_string(), "{RELEASE}".to_owned()),
        (read.to_string(), "{POOL}".to_owned()),
        (refused.to_string(), "{LATE}".to_owned()),
        (providers.to_string(), "{PROVIDERS}".to_owned()),
        (here, "{DAEMON}".to_owned()),
        (gone, "{GONE}".to_owned()),
    ];
    // Longest first, so no ID is replaced inside another.
    names.sort_by_key(|(id, _)| std::cmp::Reverse(id.len()));
    for (id, name) in names {
        text = text.replace(&id, &name);
    }
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(snapshot_path(), &text).expect("the table is written");
        return;
    }
    let committed = std::fs::read_to_string(snapshot_path()).unwrap_or_default();
    assert!(
        committed == text,
        "the compute family's failures or receipts differ from tests/failures.json: a \
         refusal's code, reason, message and retry flag, and an output's value, are what \
         clients read. Keep them as they were.\nnow:\n{text}"
    );
}
