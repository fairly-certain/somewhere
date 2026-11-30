//! Every failure the pools family raises, as its handlers raise it today: for each site the
//! code, the reason, the message, the chain and the retry flag (development-loop-plan.md,
//! "Phase 5"). The handlers are the registry's own, driven directly with an effect call,
//! first before the daemon opens and then over core's real driver loop with stand-ins for the
//! machines and access families, with the receipt of each success on the way, so an output's
//! value is held too. An Operation's ID is written as its placeholder. The table is
//! tests/failures.json; `SOMEWHERE_SCHEMA_BLESS=1` rewrites it, and a conversion never does.
use crate::world;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::{Composer, Composition, Daemon, DriverConfig, Open, Started, driver};
use sw_family_pools::{Settings, register};
use sw_kernel::{
    Budget, CapabilityName, Delegation, Effect, EffectError, Intent, IntentKey, Interacted,
    KernelConfig, OperationId, OperationIntent, OperationState, Principal, RngIds, Submitted,
    ViewRequest,
};
use sw_verb::snapshot::DirectCall;
use world::{Calls, person, policy, pools, stand_in};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

fn snapshot_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/failures.json")
}

fn composition() -> Composition {
    let mut composer = Composer::new();
    composer.adapter("stub");
    for capability in [
        "machine.fork.v1",
        "machine.stop.v1",
        "machine.start.v1",
        "machine.checkpoint.v1",
        "machine.revert.v1",
        "access.grant.v1",
    ] {
        // The revert of eval-2 fails.
        composer.capability(stand_in(capability, &Calls::default(), Some("eval-2")));
    }
    register(
        &mut composer,
        Settings {
            pools: pools(3),
            follow: false,
        },
    )
    .expect("the family registers");
    composer.compose(1).expect("the composition")
}

/// What a handler of the registry answers when it is called directly.
async fn call(
    composition: &Composition,
    capability: &str,
    operation: OperationId,
    arguments: Value,
    fallback: bool,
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
    // arguments, so each receipt's provider below is the code's answer.
    let direct = DirectCall::new(&decl, operation, arguments).expect("a call");
    let call = direct.call();
    if fallback {
        handler.execute(call).await.map(Interacted::Done)
    } else {
        handler.interact(call, None).await
    }
}

/// An Operation no store holds.
fn nobody() -> OperationId {
    OperationId::from_parts(Timestamp::UNIX_EPOCH, 7)
}

/// What each case answered: an error whole, or a receipt's output, native answer and summary.
struct Seen<'c>(&'c Composition, Vec<Value>);

impl Seen<'_> {
    async fn answer(&mut self, case: &str, cap: &str, op: OperationId, args: Value, run: bool) {
        match call(self.0, cap, op, args, run).await {
            Err(error) => self.1.push(json!({"case": case, "error": error})),
            Ok(Interacted::Done(r)) => self.1.push(json!({"case": case, "receipt": {
                "provider": r.provider, "output": r.output, "native": r.native, "summary": r.summary,
            }})),
            Ok(other) => panic!("{case}: neither a failure nor a receipt, {other:?}"),
        }
    }

    async fn fail(&mut self, case: &str, cap: &str, op: OperationId, args: Value) {
        self.answer(case, cap, op, args, false).await;
        assert!(
            self.1.last().is_some_and(|v| v.get("error").is_some()),
            "{case}: no failure"
        );
    }

    async fn got(&mut self, case: &str, cap: &str, op: OperationId, args: Value) {
        self.answer(case, cap, op, args, false).await;
        assert!(
            self.1.last().is_some_and(|v| v.get("receipt").is_some()),
            "{case}: no receipt"
        );
    }

    /// The handler's `execute`, which only a caller outside the kernel's driver runs.
    async fn fail_fallback(&mut self, case: &str, cap: &str, op: OperationId, args: Value) {
        self.answer(case, cap, op, args, true).await;
        assert!(
            self.1.last().is_some_and(|v| v.get("error").is_some()),
            "{case}: no failure"
        );
    }
}

fn intent(principal: Principal, key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal,
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: CapabilityName::new(capability).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

fn delegated(run: &str, delegation: &Delegation, key: &str, cap: &str, args: Value) -> Intent {
    let run: Principal = format!("agent:claude/{run}").parse().expect("a run");
    let mut intent = intent(run, key, cap, args);
    intent.delegation = Some(delegation.clone());
    intent
}

/// Waits for `check`, reading again as the daemon commits.
async fn until<F, Fut>(daemon: &Daemon, what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut changes = daemon.feed().changes();
    for _ in 0..400 {
        if check().await {
            return;
        }
        daemon.tick();
        // Real time bounds only how long a wait for the next commit lasts: the clock the
        // daemon reads is the manual one, so no row's value depends on it. A slow host can
        // only fail the wait ("never happened"), never change what the table records.
        // ast-grep-ignore: no-real-timeout-in-test-files -- debt(timeout): a step waits out 25 ms when no commit follows the tick
        let _ = tokio::time::timeout(Duration::from_millis(25), changes.changed()).await;
    }
    panic!("{what} never happened");
}

async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

async fn record(daemon: &Daemon, id: OperationId) -> sw_kernel::Operation {
    daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded")
        .record
}

async fn settled(daemon: &Daemon, id: OperationId) -> sw_kernel::Operation {
    until(daemon, "the Operation settles", || async {
        matches!(record(daemon, id).await.state, OperationState::Settled(_))
    })
    .await;
    record(daemon, id).await
}

async fn awaiting(daemon: &Daemon, id: OperationId) {
    until(daemon, "the borrow lends its member", || async {
        record(daemon, id).await.awaiting
    })
    .await;
}

/// A delegation for `run` under the ceiling pool-runs until `expires`, and the grant's
/// Operation.
async fn delegate(daemon: &Daemon, run: &str, expires: Timestamp) -> (Delegation, OperationId) {
    let args =
        json!({"run": format!("agent:claude/{run}"), "ceiling": "pool-runs", "expires": expires});
    let key = format!("delegate-{run}");
    let cap = "kernel.delegation.grant.v1";
    let granted = accepted(daemon, intent(person(), &key, cap, args)).await;
    let decision = record(daemon, granted).await.decisions[0];
    until(daemon, "the delegation holds", || async {
        daemon.grant(decision).await.expect("the grant").at.holds()
    })
    .await;
    (
        daemon.grant(decision).await.expect("the grant").delegation,
        granted,
    )
}

/// An Operation of `run`'s, settled.
async fn act(daemon: &Daemon, run: &str, delegation: &Delegation) -> OperationId {
    let args = json!({"machine": "eval-1", "destination": "gitlab"});
    let key = format!("grant-{run}");
    let op = accepted(
        daemon,
        delegated(run, delegation, &key, "access.grant.v1", args),
    )
    .await;
    settled(daemon, op).await;
    op
}

/// A borrow of `member` by run-1 that the run returns, settled.
async fn borrowed_and_returned(
    rig: &(Daemon, Arc<ManualClock>),
    one: &Delegation,
    member: &str,
) -> OperationId {
    let (daemon, clock) = rig;
    let args = json!({"pool": "eval", "member": member});
    let key = format!("borrow-{member}");
    let borrow = accepted(
        daemon,
        delegated("run-1", one, &key, "pool.borrow.v1", args),
    )
    .await;
    awaiting(daemon, borrow).await;
    let args = json!({"borrow": borrow.to_string()});
    let key = format!("return-{member}");
    let back = accepted(
        daemon,
        delegated("run-1", one, &key, "pool.return.v1", args),
    )
    .await;
    settled(daemon, back).await;
    // With no read followed, the borrow wakes on its own time and settles.
    clock.advance(SignedDuration::from_mins(11));
    settled(daemon, borrow).await;
    borrow
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_and_receipt_is_the_table() {
    let composition = composition();
    let mut seen = Seen(&composition, Vec::new());
    let no = nobody();
    let pool = json!({"pool": "eval"});
    let eval1 = json!({"pool": "eval", "member": "eval-1"});
    let nothing = json!({"borrow": "op_nothing"});
    let machine = json!({"machine": "eval-1"});
    let reset = json!({"pool": "eval", "member": "m", "instance": "docker", "checkpoint": "c"});
    let mut extra = reset.clone();
    extra["borrow"] = json!("b");
    extra["run"] = Value::Null;
    extra["extra"] = json!(1);
    let (observe, read, fill) = ("pool.observe.v1", "pool.fill.read.v1", "pool.fill.v1");
    let (borrow, ret, grants) = ("pool.borrow.v1", "pool.return.v1", "pool.grants.read.v1");
    let reset_cap = "pool.reset.v1";
    // Before the daemon opens.
    let early = [
        ("observe, no daemon", observe, json!({})),
        ("observe, members it ignores", observe, json!({"x": 1})),
        ("fill.read, no daemon", read, pool.clone()),
        ("borrow, no daemon", borrow, eval1.clone()),
        ("return, no daemon", ret, nothing.clone()),
        ("grants, no daemon", grants, machine.clone()),
        ("fill.read, unknown pool", read, json!({"pool": "nope"})),
        (
            "borrow, unknown pool",
            borrow,
            json!({"pool": "nope", "member": "eval-1"}),
        ),
        ("fill, no read", fill, pool.clone()),
        (
            "fill.read, unknown member",
            read,
            json!({"pool": "eval", "size": 2}),
        ),
        ("fill.read, short sequence", read, json!([])),
        ("fill, missing member", fill, json!({})),
        (
            "borrow, unknown member",
            borrow,
            json!({"pool": "eval", "member": "m", "run": "r"}),
        ),
        (
            "borrow, wrong type",
            borrow,
            json!({"pool": 1, "member": "m"}),
        ),
        ("borrow, short sequence", borrow, json!(["eval"])),
        ("return, missing member", ret, json!({})),
        ("return, short sequence", ret, json!([])),
        (
            "grants, unknown member",
            grants,
            json!({"machine": "m", "pool": "eval"}),
        ),
        ("grants, short sequence", grants, json!([])),
        ("reset, missing member", reset_cap, reset),
        ("reset, unknown member", reset_cap, extra),
        (
            "reset, short sequence",
            reset_cap,
            json!(["eval", "m", "docker", "c"]),
        ),
    ];
    for (case, capability, arguments) in early {
        seen.fail(case, capability, no, arguments).await;
    }

    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(41)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let d = &daemon;
    seen.fail("borrow, no members yet", borrow, no, eval1.clone())
        .await;
    seen.got("fill.read, before the fill", read, no, pool.clone())
        .await;
    seen.got("grants, none", grants, no, machine.clone()).await;
    let reset = json!({"pool": "eval", "member": "m", "instance": "docker", "checkpoint": "c", "borrow": "b"});
    seen.got(
        "reset, own effect with no run",
        reset_cap,
        no,
        reset.clone(),
    )
    .await;
    let mut reset = reset;
    reset["run"] = json!("agent:claude/r");
    seen.got("reset, own effect with a run", reset_cap, no, reset)
        .await;
    let fill = accepted(d, intent(person(), "fill", fill, pool.clone())).await;
    let result = settled(d, fill).await.result.expect("a result");
    let filled = result.output.clone();
    seen.1.push(json!({"case": "fill, settled", "result": {"output": result.output, "summary": result.summary}}));
    seen.got("fill.read, full", read, no, pool.clone()).await;
    seen.got("observe, filled", observe, no, json!({})).await;
    let eval9 = json!({"pool": "eval", "member": "eval-9"});
    seen.fail("borrow, not a member", borrow, no, eval9).await;
    seen.fail("return, not a borrow", ret, no, nothing).await;
    let eval3 = json!({"pool": "eval", "member": "eval-3"});
    seen.fail_fallback("borrow, run outside the driver", borrow, no, eval3.clone())
        .await;

    let later = clock.now() + SignedDuration::from_hours(4);
    let (one, _) = delegate(d, "run-1", later).await;
    let (two, _) = delegate(d, "run-2", later).await;
    let (revoked, revoked_grant) = delegate(d, "run-r", later).await;
    let (short, _) = delegate(d, "run-x", clock.now() + SignedDuration::from_mins(30)).await;
    let of_two = act(d, "run-2", &two).await;
    let of_revoked = act(d, "run-r", &revoked).await;
    let of_short = act(d, "run-x", &short).await;
    let cancel = OperationIntent::Cancel {
        key: IntentKey::new("revoke").expect("a key"),
    };
    d.deliver(revoked_grant, cancel, person())
        .await
        .expect("the revoke");
    until(d, "the delegation is revoked", || async {
        !d.grant(revoked.granted_by)
            .await
            .expect("the grant")
            .at
            .holds()
    })
    .await;
    seen.fail(
        "borrow, revoked delegation",
        borrow,
        of_revoked,
        eval3.clone(),
    )
    .await;

    let rig = (daemon, clock.clone());
    let d = &rig.0;
    let args = json!({"pool": "eval", "member": "eval-1"});
    let b1 = accepted(d, delegated("run-1", &one, "borrow-1", borrow, args)).await;
    awaiting(d, b1).await;
    seen.fail("borrow, leased", borrow, no, eval1.clone()).await;
    let b1_text = json!({"borrow": b1.to_string()});
    seen.fail("return, not the borrower", ret, of_two, b1_text)
        .await;
    let back = json!({"borrow": b1.to_string()});
    let returned = accepted(d, delegated("run-1", &one, "return-1", ret, back)).await;
    let result = settled(d, returned).await.result.expect("a result");
    seen.1.push(json!({"case": "return, settled", "result": {"output": result.output, "summary": result.summary}}));
    clock.advance(SignedDuration::from_mins(11));
    let result = settled(d, b1).await.result.expect("a result");
    seen.1.push(json!({"case": "borrow, settled", "result": {"output": result.output, "summary": result.summary}}));
    let again = json!({"borrow": b1.to_string()});
    seen.got("return, after the borrow settled", ret, returned, again)
        .await;
    seen.got("borrow, returned", borrow, b1, eval1.clone())
        .await;
    seen.fail("borrow, resetting", borrow, no, eval1).await;

    let b2 = borrowed_and_returned(&rig, &one, "eval-2").await;
    let checkpoint = filled["fill"]["members"]
        .as_array()
        .expect("members")
        .iter()
        .find(|m| m["machine"] == "eval-2")
        .expect("eval-2")["checkpoint"]
        .clone();
    let args = json!({"pool": "eval", "member": "eval-2", "instance": "docker", "checkpoint": checkpoint, "borrow": b2.to_string(), "run": "agent:claude/run-1"});
    let r2 = accepted(d, intent(person(), "reset-2", reset_cap, args)).await;
    settled(d, r2).await;
    let eval2 = json!({"pool": "eval", "member": "eval-2"});
    seen.fail("borrow, broken", borrow, no, eval2).await;
    clock.advance(SignedDuration::from_mins(9));
    seen.fail("borrow, expired delegation", borrow, of_short, eval3)
        .await;

    rig.0.stop();
    thread.join().expect("the driver ends");
    let gone = rig
        .0
        .view(ViewRequest {
            view: "pool".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::default(),
            context: Default::default(),
        })
        .await
        .expect_err("the daemon is gone")
        .to_string();
    seen.fail("observe, daemon gone", observe, no, json!({}))
        .await;
    seen.fail("grants, daemon gone", grants, no, machine).await;

    let mut ids = vec![
        ("{FILL}", fill.to_string()),
        ("{B1}", b1.to_string()),
        ("{B2}", b2.to_string()),
        ("{R2}", r2.to_string()),
        ("{RETURN}", returned.to_string()),
    ];
    for m in filled["fill"]["members"].as_array().expect("members") {
        let name = match m["machine"].as_str() {
            Some("eval-1") => "{SEAL1}",
            Some("eval-2") => "{SEAL2}",
            _ => "{SEAL3}",
        };
        ids.push((name, m["checkpoint"].as_str().expect("a seal").to_owned()));
    }
    let mut text = serde_json::to_string_pretty(&Value::Array(seen.1)).expect("the table");
    text.push('\n');
    // Longest first, so no ID is replaced inside another.
    let mut names: Vec<(String, String)> =
        ids.into_iter().map(|(n, id)| (id, n.to_owned())).collect();
    names.push((gone, "{GONE}".to_owned()));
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
        "the pools family's failures or receipts differ from tests/failures.json: a refusal's \
         code, reason, message and retry flag, and an output's value, are what clients read. \
         Keep them as they were.\nnow:\n{text}"
    );
}
