//! The step loop's p99 under S8's load with a hung listing (rust-r2.md, "The P7 path and the
//! scorecard": `kernel.step.p99`, finding F5; commit 20). Three fake instances are listed on
//! their recurring schedule through the real driver; the `stuck` instance's listing never
//! answers, as a provider call blocked on a dead connection; a start on it holds that
//! instance's writer and a second start waits, never begun; and a burst of starts on
//! `local` runs beside them. Every `Kernel::step` the driver ran is timed. The isolation
//! claims hold in every run. The p99 over the newest steps is a wall-clock time that the
//! host's other work stretches, so only a full run, `make p7` on a quiet host, holds
//! it to the scorecard's limit for `kernel.step.p99@full`. A quick run measures it and fails
//! nothing on it, as the Go P7 gates treat the S8 slow subscribers (finding F27). With
//! `SOMEWHERE_SCORECARD` naming a file, every run appends the measurement under its run kind as
//! the line the Go scorecard tools read.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::{
    Deps, Instance, InstanceConfig, InstanceId, InstanceRegistry, InventoryQuery, LifecycleAction,
    ManualClock, OperationContext, ProviderKind, TransitionRequest,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, EntryKind,
    Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationId, OperationState, Principal,
    Rate, Receipt, Recurrence, RngIds, SchemaDoc, SourceBudget, Submitted, Terminal, ViewDecl,
    ViewRequest,
};

/// The starts in the burst: enough steps to fill most of the driver's window of 4,096.
const BURST: usize = 1000;
/// The metric the scorecard keeps the limit under, for the full run kind.
const METRIC: &str = "kernel.step.p99";

/// The scorecard run kind this run records under, named by `SOMEWHERE_SCORECARD_RUN` with the Go
/// gates' words (`scorecard.RunFull`, `scorecard.RunQuick`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Run {
    /// `make p7`: one measurement at a time on a quiet host, so the step loop's
    /// wall-clock p99 is held to its limit.
    Full,
    /// Every other run, such as `make rust` or `cargo test` beside other builds: the
    /// p99 is measured and recorded and fails nothing, because the host's other work
    /// stretches a step's wall clock. An unset or empty variable names this kind.
    Quick,
}

impl Run {
    fn from_env() -> Self {
        match std::env::var("SOMEWHERE_SCORECARD_RUN") {
            Ok(kind) if kind == "full" => Self::Full,
            Ok(kind) if kind == "quick" || kind.is_empty() => Self::Quick,
            Err(std::env::VarError::NotPresent) => Self::Quick,
            other => panic!("SOMEWHERE_SCORECARD_RUN names full or quick, not {other:?}"),
        }
    }

    /// The run kind as a scorecard line's `run` and a threshold key's suffix carry it.
    fn kind(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Quick => "quick",
        }
    }
}

fn name(text: &str) -> CapabilityName {
    CapabilityName::new(text).expect("a capability name")
}

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("default")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "fleet.*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("digest"),
    }
}

/// The instances by ID, each the fake kind's.
type Instances = BTreeMap<String, Instance>;

fn instance_of<'a>(
    instances: &'a Instances,
    call: &EffectCall<'_>,
) -> Result<&'a Instance, EffectError> {
    let id = call.arguments["instance"].as_str().unwrap_or_default();
    instances.get(id).ok_or_else(|| EffectError {
        code: sw_kernel::Code::Failed,
        reason: sw_kernel::reason::SW_EFFECT_FAILED,
        message: format!("no instance {id}"),
        chain: Vec::new(),
        retryable: false,
    })
}

/// `fleet.list.v1`: the instance's inventory, except that `stuck`'s never answers.
struct List {
    instances: Arc<Instances>,
}

impl Execute for List {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let instance = instance_of(&self.instances, &call)?;
            if instance.id.as_str() == "stuck" {
                // A listing blocked on a dead connection: it never returns.
                std::future::pending::<()>().await;
            }
            let inventory = instance.inventory.clone().ok_or_else(|| EffectError {
                code: sw_kernel::Code::Failed,
                reason: sw_kernel::reason::SW_EFFECT_FAILED,
                message: "no inventory".into(),
                chain: Vec::new(),
                retryable: false,
            })?;
            let page = inventory.observe(InventoryQuery::default()).await?;
            let machines: Vec<Value> = page
                .resources
                .iter()
                .map(|r| json!({"machine": r.name, "state": r.state}))
                .collect();
            let mut output = Map::new();
            output.insert("machines".into(), Value::Array(machines));
            Ok(Receipt {
                provider: instance.id.to_string(),
                native: json!({"machines": page.resources.len()}),
                output,
                summary: "listed".into(),
                resource_generation: None,
            })
        })
    }
}

/// `fleet.machine.start.v1`: a start through the instance's lifecycle, held forever on
/// `stuck`.
struct Start {
    instances: Arc<Instances>,
}

impl Execute for Start {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let op = OperationContext::of(&call, None);
        Box::pin(async move {
            let instance = instance_of(&self.instances, &call)?;
            if instance.id.as_str() == "stuck" {
                std::future::pending::<()>().await;
            }
            let lifecycle = instance.lifecycle.clone().ok_or_else(|| EffectError {
                code: sw_kernel::Code::Failed,
                reason: sw_kernel::reason::SW_EFFECT_FAILED,
                message: "no lifecycle".into(),
                chain: Vec::new(),
                retryable: false,
            })?;
            let request = TransitionRequest {
                resource: call.arguments["machine"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                action: LifecycleAction::Start,
                generation: None,
                force: false,
            };
            let done = lifecycle.transition(&op, request).await?;
            Ok(done.receipt(&instance.id))
        })
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-08T15:00:00Z".parse().expect("an instant"),
    ));
    let deps = Deps::clock(clock.clone());
    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_fake::factory().expect("the fake kind"))
        .expect("register");
    let mut instances = Instances::new();
    for (id, machines) in [("local", BURST + 40), ("boat-eu", 15), ("stuck", 5)] {
        let resources: Vec<Value> = (0..machines)
            .map(|i| json!({"name": format!("{id}/m-{i:04}"), "state": "stopped"}))
            .collect();
        let built = registry
            .configure(
                &InstanceConfig {
                    id: InstanceId::new(id).expect("an ID"),
                    kind: ProviderKind::new("fake").expect("a kind"),
                    configuration: json!({"resources": resources}),
                },
                &deps,
            )
            .expect("configure")
            .clone();
        instances.insert(id.to_owned(), built);
    }
    let instances = Arc::new(instances);
    let mut composer = Composer::new();
    let mut list = CapabilityDecl::new(
        name("fleet.list.v1"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
        )
        .expect("schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        Effect::RepeatableRead(Arc::new(List {
            instances: instances.clone(),
        })),
        "local",
    )
    .recurring(Recurrence {
        interval: SignedDuration::from_mins(1),
        jitter: SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|arguments: &Value| {
            Ok(format!("instance:{}", arguments["instance"].as_str().unwrap_or_default()))
        }),
        budget: SourceBudget {
            capacity: 10,
            refill: Rate {
                tokens_per_hour: 600.0,
            },
        },
    });
    list.instance = Some("/instance".into());
    list.publishes = vec!["fleet".into(), "operation".into()];
    let mut start = CapabilityDecl::new(
        name("fleet.machine.start.v1"),
        SchemaDoc::parse(
            r#"{"type":"object","required":["instance","machine"],"properties":{"instance":{"type":"string"},"machine":{"type":"string"}}}"#,
        )
        .expect("schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        Effect::IdempotentWrite(Arc::new(Start {
            instances: instances.clone(),
        })),
        "local",
    );
    start.instance = Some("/instance".into());
    let mut fleet = ViewDecl::new(
        FoldSpec {
            view: "fleet".into(),
            key: "/machine".into(),
            replace: true,
            stale_seconds: Some(150),
            unavailable_seconds: Some(300),
        },
        name("fleet.list.v1"),
        "/machines",
    );
    fleet.source = Some("/instance".into());
    composer.capability(list).capability(start).fold(fleet);
    for instance in instances.values() {
        composer.instance(instance.clone());
    }
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(8)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    Rig { _dir: dir, daemon }
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: "example@mac".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: name(capability),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

async fn begun(daemon: &Daemon, id: OperationId) -> bool {
    daemon
        .operation(id)
        .await
        .expect("read")
        .expect("recorded")
        .journal
        .iter()
        .any(|e| e.kind() == EntryKind::EffectBegun)
}

/// The limit and noise band `kernel.step.p99@full` has in the scorecard's thresholds. The
/// quick kind has none, so its lines are untracked.
fn threshold() -> (f64, f64) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/testdata/scorecard/thresholds.json");
    let text = std::fs::read_to_string(&path).expect("the thresholds");
    let all: Value = serde_json::from_str(&text).expect("the thresholds read");
    let line = &all[format!("{METRIC}@{}", Run::Full.kind())];
    (
        line["limit"].as_f64().expect("a limit"),
        line["noise"].as_f64().expect("a noise band"),
    )
}

/// Appends the measurement under run's kind to `SOMEWHERE_SCORECARD` when it names a file.
fn record(run: Run, p99: f64, steps: u64) {
    let Ok(path) = std::env::var("SOMEWHERE_SCORECARD") else {
        return;
    };
    if path.is_empty() {
        return;
    }
    let line = json!({
        "metric": METRIC,
        "value": (p99 * 1000.0).round() / 1000.0,
        "unit": "ms",
        "stat": "p99",
        "n": steps,
        "run": run.kind(),
        "commit": std::env::var("SOMEWHERE_SCORECARD_COMMIT").unwrap_or_default(),
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the step record's wall-clock stamp
        "at": jiff::Timestamp::now().to_string(),
    });
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("the scorecard file");
    writeln!(file, "{line}").expect("write");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hung_listing_leaves_the_step_loops_p99_within_its_limit() {
    let rig = rig();
    let daemon = &rig.daemon;
    for instance in ["local", "boat-eu", "stuck"] {
        accepted(
            daemon,
            intent(
                &format!("list-{instance}"),
                "fleet.list.v1",
                json!({"instance": instance}),
            ),
        )
        .await;
    }
    let mut on_stuck = Vec::new();
    for n in 0..2 {
        on_stuck.push(
            accepted(
                daemon,
                intent(
                    &format!("start-stuck-{}", n + 1),
                    "fleet.machine.start.v1",
                    json!({"instance": "stuck", "machine": format!("stuck/m-{n:04}")}),
                ),
            )
            .await,
        );
    }
    let before = daemon.load().steps.count;
    let mut burst = Vec::new();
    for n in 0..BURST {
        burst.push(
            accepted(
                daemon,
                intent(
                    &format!("burst-local-{n:04}"),
                    "fleet.machine.start.v1",
                    json!({"instance": "local", "machine": format!("local/m-{n:04}")}),
                ),
            )
            .await,
        );
    }
    // Each start is read again at each commit the driver publishes while the listing hangs.
    // The timeout bounds a hang of the whole burst; no read waits it out. A burst of a
    // thousand starts on a loaded host takes more than a minute.
    let mut changes = daemon.feed().changes();
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the burst's settlements, read at each commit
    let states = tokio::time::timeout(Duration::from_secs(600), async {
        let mut states = Vec::new();
        for id in &burst {
            loop {
                changes.borrow_and_update();
                let read = daemon
                    .operation(*id)
                    .await
                    .expect("read")
                    .expect("recorded");
                if read.record.settled() {
                    states.push(read.record.state);
                    break;
                }
                changes.changed().await.expect("the feed");
            }
        }
        states
    })
    .await
    .expect("the burst never settled");
    for state in states {
        assert_eq!(state, OperationState::Settled(Terminal::Succeeded));
    }
    // The hung instance holds only its own writer: one of its two starts began and is held,
    // and the other waits, never begun, while every start on local settled and the Views
    // answer. The writer runs one write at a time and does not promise the order of
    // acceptance: when both starts are accepted before the step that begins one, as on a
    // busy host, either may take it.
    let mut began = Vec::new();
    for id in on_stuck {
        began.push(begun(daemon, id).await);
    }
    assert_eq!(
        began.iter().filter(|b| **b).count(),
        1,
        "exactly one start on stuck began and holds its writer: {began:?}"
    );
    let fleet = daemon
        .view(ViewRequest {
            view: "fleet".into(),
            ..ViewRequest::default()
        })
        .await
        .expect("the fleet View answers");
    let stuck = fleet.coverage.iter().find(|c| c.source == "stuck");
    assert!(stuck.is_none(), "the hung listing never read: {stuck:?}");
    assert!(fleet.coverage.iter().any(|c| c.source == "local"));

    let load = daemon.load();
    let steps = load.steps.count - before;
    assert!(steps as usize >= BURST, "{steps} steps timed");
    let run = Run::from_env();
    let (limit, noise) = threshold();
    record(run, load.steps.p99_ms, steps);
    eprintln!(
        "kernel | step loop, {} run | {steps} steps under the S8 load with a hung listing: p99 {:.3} ms, p95 {:.3} ms; the full run's limit {limit} ms with {noise} noise",
        run.kind(),
        load.steps.p99_ms,
        load.steps.p95_ms
    );
    match run {
        Run::Full => assert!(
            load.steps.p99_ms <= limit * (1.0 + noise),
            "the step loop's p99 {:.3} ms is past {METRIC}@full's limit {limit} ms",
            load.steps.p99_ms
        ),
        Run::Quick => {}
    }
}
