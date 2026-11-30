//! The property world and its steps (rust-workspace.md, "Property tests from the same
//! steps"). A [`Sequence`] is a seed and a list of [`Move`]s: the client actions, faults
//! and clock moves the scenario files use, as the Go property tests wrote them, so a Go
//! regression file is a Rust one. [`play`] runs a sequence over a fresh world and checks,
//! after every move, the thirteen invariants and these properties across the world:
//!
//! - Intent: one Operation per parent, key and payload digest across the daemons; a key
//!   is only ever at its persisted authority; a retry names the same Operation, or is
//!   reconciliation when its receipt expired, and never makes a new one; a different
//!   payload under a used key is `intent-conflict` or reconciliation, never an Operation;
//!   an answer for any attempt but the open one is refused.
//! - Lease: one holder per resource across the daemons, and a resource's fencing number
//!   never decreases.
//! - Provider: at most one `machine.start` effect per Intent key, whatever retries,
//!   restarts and kills happened.
//! - Generation: a submission whose `resource_generation` is behind the machine's never
//!   begins an effect, and an Operation that began one pinned the Generation it named. Each
//!   daemon reads its provider's inventory as itself before the first step, as `forged`
//!   does at each start, so its resource fold holds every machine.
//!
//! The world is two daemons: the laptop `dmn_A` with three machines, and the unattended
//! workflow owner `dmn_B` on the remote profile. `example@mac` has the saved approvals S1
//! and S2 rely on; `sarah@mac` only those for a workflow's children, so her machine starts
//! and workflows ask, and an answer resumes them.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_kernel::policy::LayerName;
use sw_kernel::{
    Body, EffectClass, EntryKind, IntentKey, OperationId, OperationIntent, Refusal, ResourceKind,
    Scope, Submitted, WaitSubject, reason,
};

use crate::load::{
    CapabilitySpec, DaemonSpec, MachineSpec, Noun, OneOrMany, SavedSpec, Scenario, Setup, Span,
};
use crate::world::{World, WorldError, action};
use sw_provider_fake::{EffectFilter, WorkerFault};

/// The world's clients, principals, machines and workspace.
pub const CLIENTS: &[&str] = &["android", "cli"];
pub const PRINCIPALS: &[&str] = &["example@mac", "sarah@mac"];
pub const MACHINES: &[&str] = &["apple/int-9313", "apple/int-9299", "apple/int-9255"];
pub const WORKFLOW: &str = "ws_apple_int-9313";
pub const DAEMONS: &[&str] = &["dmn_A", "dmn_B"];

/// One generated step, concrete enough to replay without the generator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Move {
    pub kind: MoveKind,
    pub client: Option<String>,
    pub principal: Option<String>,
    pub key: Option<String>,
    pub what: Option<String>,
    pub daemon: Option<String>,
    pub after: Option<EntryKind>,
    pub reply: Option<sw_kernel::Reply>,
    #[serde(rename = "for")]
    pub for_: Option<String>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub drop: bool,
    #[serde(default)]
    pub every: bool,
}

/// The step kinds. `lose_receipt` loses the answer of `key`'s next run: the provider
/// performs the effect and the kernel hears that its outcome is unknown.
/// `compact` advances the clock to the daemon's next compaction, which runs it, as every
/// clock advance past one does. A submit with `stale` sends a `resource_generation` one
/// behind the machine's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveKind {
    /// A fresh key: a machine start, or a workflow on the workspace owned by `dmn_B`.
    #[default]
    Submit,
    /// The persisted Intent again, same key and payload.
    SubmitSame,
    /// The persisted key with a different payload.
    SubmitOther,
    /// `build.flaky.v1` keyed `what` under the root Operation keyed `key`.
    SubmitChild,
    /// Cancel the root Operation keyed `key`, keyed `what`.
    Cancel,
    /// Answer the attempt `what` of the root Operation keyed `key`.
    Answer,
    Clock,
    Compact,
    KillClient,
    RestartClient,
    Partition,
    Heal,
    RestartDaemon,
    /// Kill `daemon` at the boundary after an entry of kind `after`, of `key` when set.
    KillDaemon,
    /// Kill the worker of `key`'s next effect, or of every one.
    KillWorkerBeforeNextEntry,
    /// The provider is unavailable for `for` from `key`'s next boundary.
    DelayRead,
    LoseReceipt,
}

impl MoveKind {
    /// Every kind, in declaration order.
    pub const ALL: [MoveKind; 17] = [
        MoveKind::Submit,
        MoveKind::SubmitSame,
        MoveKind::SubmitOther,
        MoveKind::SubmitChild,
        MoveKind::Cancel,
        MoveKind::Answer,
        MoveKind::Clock,
        MoveKind::Compact,
        MoveKind::KillClient,
        MoveKind::RestartClient,
        MoveKind::Partition,
        MoveKind::Heal,
        MoveKind::RestartDaemon,
        MoveKind::KillDaemon,
        MoveKind::KillWorkerBeforeNextEntry,
        MoveKind::DelayRead,
        MoveKind::LoseReceipt,
    ];

    /// Whether the runner runs a step of this kind: every kind, since O1 built
    /// `lose_receipt`.
    pub fn runs(self) -> bool {
        match self {
            MoveKind::Submit
            | MoveKind::SubmitSame
            | MoveKind::SubmitOther
            | MoveKind::SubmitChild
            | MoveKind::Cancel
            | MoveKind::Answer
            | MoveKind::Clock
            | MoveKind::Compact
            | MoveKind::KillClient
            | MoveKind::RestartClient
            | MoveKind::Partition
            | MoveKind::Heal
            | MoveKind::RestartDaemon
            | MoveKind::KillDaemon
            | MoveKind::KillWorkerBeforeNextEntry
            | MoveKind::DelayRead
            | MoveKind::LoseReceipt => true,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            MoveKind::Submit => "submit",
            MoveKind::SubmitSame => "submit_same",
            MoveKind::SubmitOther => "submit_other",
            MoveKind::SubmitChild => "submit_child",
            MoveKind::Cancel => "cancel",
            MoveKind::Answer => "answer",
            MoveKind::Clock => "clock",
            MoveKind::Compact => "compact",
            MoveKind::KillClient => "kill_client",
            MoveKind::RestartClient => "restart_client",
            MoveKind::Partition => "partition",
            MoveKind::Heal => "heal",
            MoveKind::RestartDaemon => "restart_daemon",
            MoveKind::KillDaemon => "kill_daemon",
            MoveKind::KillWorkerBeforeNextEntry => "kill_worker_before_next_entry",
            MoveKind::DelayRead => "delay_read",
            MoveKind::LoseReceipt => "lose_receipt",
        }
    }
}

impl Move {
    /// The step as one flow-style YAML line, as a regression file writes it.
    pub fn to_yaml(&self) -> String {
        let mut members = vec![format!("kind: {}", self.kind.name())];
        let mut text = |name: &str, value: &Option<String>| {
            if let Some(value) = value {
                members.push(format!("{name}: {value}"));
            }
        };
        text("client", &self.client);
        text("principal", &self.principal);
        text("key", &self.key);
        text("what", &self.what);
        text("daemon", &self.daemon);
        if let Some(after) = self.after {
            members.push(format!("after: {}", kind_name(after)));
        }
        if let Some(reply) = self.reply {
            let reply = match reply {
                sw_kernel::Reply::Once => "once",
                sw_kernel::Reply::Always => "always",
                sw_kernel::Reply::Reject => "reject",
            };
            members.push(format!("reply: {reply}"));
        }
        if let Some(span) = &self.for_ {
            members.push(format!("for: {span}"));
        }
        for (name, on) in [
            ("stale", self.stale),
            ("drop", self.drop),
            ("every", self.every),
        ] {
            if on {
                members.push(format!("{name}: true"));
            }
        }
        format!("{{{}}}", members.join(", "))
    }

    /// Whether the runner runs the step.
    pub fn runs(&self) -> bool {
        self.kind.runs()
    }
}

fn kind_name(kind: EntryKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// A replayable run: the seed the world's IDs are drawn from and its steps. A regression
/// file under `testing/scenario/testdata/property/` has this shape.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sequence {
    pub seed: u64,
    pub steps: Vec<Move>,
}

impl Sequence {
    /// Reads a regression file strictly.
    pub fn load(path: &Path) -> Result<Sequence, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let options = serde_saphyr::options!(strict_booleans: true, reject_unsupported_tags: true);
        serde_saphyr::from_str_with_options(&text, options)
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The sequence as a regression file, with `comment` as its opening lines.
    pub fn to_yaml(&self, comment: &str) -> String {
        let mut out = String::new();
        for line in comment.lines() {
            let _ = writeln!(out, "# {line}");
        }
        let _ = writeln!(out, "seed: {}\nsteps:", self.seed);
        for step in &self.steps {
            let _ = writeln!(out, "  - {}", step.to_yaml());
        }
        out
    }

    /// The first step R1 does not run, if any.
    pub fn unrun(&self) -> Option<&Move> {
        self.steps.iter().find(|m| !m.runs())
    }
}

/// The scenario the property world is built from.
pub fn scenario(seed: u64) -> Scenario {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/proposals/forge/core-platform/fixtures");
    let machines = MACHINES
        .iter()
        .enumerate()
        .map(|(i, name)| MachineSpec {
            name: (*name).to_owned(),
            state: "stopped".into(),
            generation: 3 + 4 * i as u64,
        })
        .collect();
    let mut saved = vec![
        SavedSpec {
            principal: "example@mac".into(),
            action: "machine.start.*".into(),
            resources: MACHINES.iter().map(|m| (*m).to_owned()).collect(),
            scope: LayerName::User,
        },
        SavedSpec {
            principal: "example@mac".into(),
            action: "workflow.preview.*".into(),
            resources: vec![WORKFLOW.into()],
            scope: LayerName::User,
        },
    ];
    for principal in PRINCIPALS {
        for action in ["compute.allocate.*", "workload.start.*"] {
            saved.push(SavedSpec {
                principal: (*principal).to_owned(),
                action: action.into(),
                resources: Vec::new(),
                scope: LayerName::User,
            });
        }
    }
    let daemon =
        |id: &str, provider: &str, machines: Vec<MachineSpec>, unattended: bool| DaemonSpec {
            id: id.into(),
            epoch: 1,
            provider: provider.into(),
            machines,
            advertises: unattended.then_some(crate::load::Advertises::Unattended),
            attempts: None,
            build: None,
            instances: None,
            pipelines: None,
            provider_class: None,
            sources: None,
            store: None,
            workspaces: None,
        };
    Scenario {
        scenario: format!("property-{seed}"),
        noun: OneOrMany::One(Noun::Intent),
        gate: Vec::new(),
        setup: Setup {
            daemons: vec![
                daemon("dmn_A", "fake-apple", machines, false),
                daemon("dmn_B", "fake-remote", Vec::new(), true),
            ],
            principals: PRINCIPALS.iter().map(|p| (*p).to_owned()).collect(),
            policy: Some("fixtures/policy-rules.yaml".into()),
            saved_approvals: saved,
            capabilities: vec![CapabilitySpec {
                name: crate::names::BUILD_FLAKY.into(),
                effect: EffectClass::RepeatableRead,
                restart_limit: Some(1),
                fault: None,
            }],
            ceilings: None,
            delegations: None,
            views: None,
        },
        steps: Vec::new(),
        invariants: Vec::new(),
        pass: Vec::new(),
        base: fixtures,
    }
}

/// Where a sequence failed: the step after which a check failed, and what failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub step: usize,
    pub problems: Vec<String>,
}

/// One world under test and what the checks remember between steps.
struct Property {
    w: World,
    /// The last Lease and fencing number seen on each resource, by daemon.
    /// The last Lease and fence seen per daemon, resource and slot: the owner's or the one
    /// held outside an owner, and the sub-Lease under it, whose fences share one sequence.
    fences: BTreeMap<(String, ResourceKind, String, bool), (sw_kernel::LeaseId, String)>,
    /// The root keys first sent with a stale `resource_generation`.
    stale: std::collections::BTreeSet<String>,
}

/// Runs `sequence` over a fresh world with its stores under `dir`, checking every
/// invariant and property after every step. A step R1 does not run is an error.
pub fn play(sequence: &Sequence, dir: &Path) -> Result<Result<(), Failure>, WorldError> {
    if let Some(step) = sequence.unrun() {
        return Err(action(format!(
            "the runner does not run {} yet",
            step.kind.name()
        )));
    }
    let mut p = Property {
        // The daemons compact their logs on the schedule, which `compact` advances to.
        w: World::with_schedules(
            &scenario(sequence.seed),
            dir,
            sw_kernel::OwnSchedules {
                heartbeat: false,
                compaction: true,
            },
        )?,
        fences: BTreeMap::new(),
        stale: std::collections::BTreeSet::new(),
    };
    p.observe()?;
    for (i, step) in sequence.steps.iter().enumerate() {
        let mut problems = match p.apply(step) {
            Ok(problems) => problems,
            Err(e) => vec![format!("the step could not be carried out: {e}")],
        };
        problems.extend(p.w.invariants().iter().map(ToString::to_string));
        problems.extend(p.check());
        if !problems.is_empty() {
            return Ok(Err(Failure { step: i, problems }));
        }
    }
    Ok(Ok(()))
}

fn need<'a>(value: &'a Option<String>, name: &str) -> Result<&'a str, WorldError> {
    value
        .as_deref()
        .ok_or_else(|| action(format!("the step needs {name}")))
}

fn span(text: &Option<String>) -> Result<jiff::SignedDuration, WorldError> {
    // The Go files write Go durations such as 2h0m0s, which read the same way.
    Span::parse(need(text, "for")?).map(|s| s.0).map_err(action)
}

impl Property {
    /// Each daemon whose provider holds machines reads its inventory as itself, as `forged`
    /// does at each start, so its resource fold holds every machine's Generation.
    fn observe(&mut self) -> Result<(), WorldError> {
        let capability = sw_kernel::CapabilityName::new(sw_names::INVENTORY_OBSERVE_V1)
            .map_err(|e| action(e.to_string()))?;
        let key =
            sw_kernel::IntentKey::new("inventory-at-start").map_err(|e| action(e.to_string()))?;
        for index in 0..self.w.nodes.len() {
            let node = &self.w.nodes[index];
            let Some(id) = node.id else { continue };
            if MACHINES.iter().all(|m| node.fake.resource(m).is_none()) {
                continue;
            }
            let intent = sw_kernel::Intent {
                principal: sw_kernel::Principal::Daemon(id),
                delegation: None,
                parent: None,
                key: key.clone(),
                capability: capability.clone(),
                arguments: json!({}),
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            };
            match self.w.send(index, &intent)? {
                Some(Ok(_)) => {}
                other => return Err(action(format!("the inventory read was answered {other:?}"))),
            }
        }
        self.w.run()
    }

    /// Carries out one step and answers the properties the step itself tests.
    fn apply(&mut self, m: &Move) -> Result<Vec<String>, WorldError> {
        let w = &mut self.w;
        let mut problems = Vec::new();
        match m.kind {
            MoveKind::Submit => {
                let client = need(&m.client, "client")?;
                let key = need(&m.key, "key")?;
                let principal = need(&m.principal, "principal")?;
                let what = need(&m.what, "what")?;
                // Keys are fresh, as a client draws them: a key any client persisted is
                // never submitted again as new.
                let used = w.clients.values().any(|c| c.intents.contains_key(key));
                if !w.client(client).alive || used {
                    return Ok(problems);
                }
                let (capability, arguments) = arguments(w, what, m.stale);
                w.submit(client, principal, key, capability, &arguments, m.drop)?;
                // Only a submission the client persisted and sent is a stale one: a draft
                // written while the authority was unreachable was never sent, and its key
                // may be drawn again for a fresh submission.
                let sent = w
                    .clients
                    .get(client)
                    .is_some_and(|c| c.intents.contains_key(key));
                if m.stale && capability == sw_names::MACHINE_START_V1 && sent {
                    self.stale.insert(key.to_owned());
                }
            }
            MoveKind::SubmitSame => {
                let client = need(&m.client, "client")?;
                let key = need(&m.key, "key")?;
                let Some((record, known)) = sendable(w, client, key) else {
                    return Ok(problems);
                };
                let before = w.by_key(key).len();
                let expired = record.intent.expires.is_some_and(|at| at <= w.now);
                match w.post(
                    client,
                    crate::statechart::Cause::Retry,
                    record.authority,
                    &record.intent,
                )? {
                    Some(Ok(Submitted::Existing { operation })) if Some(operation) == known => {}
                    Some(Ok(answer)) if known.is_some() => problems.push(format!(
                        "intent: a retry of {key}, accepted as {known:?}, was answered {answer:?}"
                    )),
                    Some(Err(refusal))
                        if known.is_some()
                            && expired
                            && refusal.reason == reason::SW_INTENT_EXPIRED => {}
                    Some(Err(refusal)) if known.is_some() => problems.push(format!(
                        "intent: a retry of {key}, accepted as {known:?}, was refused: {refusal}"
                    )),
                    _ => {}
                }
                if known.is_some() && w.by_key(key).len() != before {
                    problems.push(format!("intent: a retry of {key} made an Operation"));
                }
                w.run()?;
            }
            MoveKind::SubmitOther => {
                let client = need(&m.client, "client")?;
                let key = need(&m.key, "key")?;
                let Some((record, Some(known))) = sendable(w, client, key) else {
                    return Ok(problems);
                };
                let mut intent = record.intent.clone();
                if let Value::Object(members) = &mut intent.arguments {
                    members.insert("variant".into(), json!("other"));
                }
                let expired = intent.expires.is_some_and(|at| at <= w.now);
                let before = w.by_key(key).len();
                match w.post(
                    client,
                    crate::statechart::Cause::Retry,
                    record.authority,
                    &intent,
                )? {
                    Some(Err(refusal))
                        if refusal.code == sw_kernel::Code::IntentConflict
                            || (expired && refusal.reason == reason::SW_INTENT_EXPIRED) => {}
                    None => {}
                    other => problems.push(format!(
                        "intent: a different payload under {key} ({known}) was answered {other:?}"
                    )),
                }
                if w.by_key(key).len() != before {
                    problems.push(format!(
                        "intent: a different payload under {key} made an Operation"
                    ));
                }
                w.run()?;
            }
            MoveKind::SubmitChild => {
                let key = need(&m.key, "key")?;
                let what = need(&m.what, "what")?;
                let Some(index) = root(w, key) else {
                    return Ok(problems);
                };
                if w.nodes[index].live() {
                    let _refused: Option<Refusal> =
                        w.submit_child(key, what, crate::names::BUILD_FLAKY, &Map::new())?;
                }
            }
            MoveKind::Cancel | MoveKind::Answer => {
                let client = need(&m.client, "client")?;
                let key = need(&m.key, "key")?;
                let what = need(&m.what, "what")?;
                let Some((record, Some(id))) = sendable(w, client, key) else {
                    return Ok(problems);
                };
                let intent_key =
                    IntentKey::new(what).map_err(|e| action(format!("key {what}: {e}")))?;
                let open = w.nodes[record.authority]
                    .kernel
                    .as_ref()
                    .and_then(|k| k.operation(id))
                    .and_then(|r| r.waiting.clone())
                    .filter(|wt| wt.ask.is_some())
                    .and_then(|wt| {
                        wt.subjects.iter().find_map(|s| match &s.subject {
                            WaitSubject::Attempt(_, n) if !s.satisfied => Some(n.key()),
                            _ => None,
                        })
                    });
                let intent = if m.kind == MoveKind::Cancel {
                    OperationIntent::Cancel { key: intent_key }
                } else {
                    OperationIntent::Answer {
                        key: intent_key,
                        reply: Some(m.reply.unwrap_or(sw_kernel::Reply::Once)),
                        code: None,
                    }
                };
                let by = record.intent.principal.clone();
                let answer = w.deliver(record.authority, id, intent, &by)?;
                // A retry of an answer already admitted is the same Intent, by its key.
                if m.kind == MoveKind::Answer
                    && open.as_deref() != Some(what)
                    && matches!(answer, Some(Ok(Submitted::Delivered { .. })))
                {
                    problems.push(format!(
                        "intent: an answer for {what} of {key}, whose open attempt is {open:?}, was taken"
                    ));
                }
                w.run()?;
            }
            MoveKind::Clock => w.advance(span(&m.for_)?)?,
            MoveKind::KillClient | MoveKind::RestartClient => {
                let client = need(&m.client, "client")?;
                w.client(client).alive = m.kind == MoveKind::RestartClient;
            }
            MoveKind::Partition | MoveKind::Heal => {
                let pair = (
                    need(&m.client, "client")?.to_owned(),
                    need(&m.daemon, "daemon")?.to_owned(),
                );
                if m.kind == MoveKind::Partition {
                    w.partitions.insert(pair);
                } else {
                    w.partitions.remove(&pair);
                }
            }
            MoveKind::RestartDaemon => {
                let index = w.node(need(&m.daemon, "daemon")?)?;
                if !w.nodes[index].suspended {
                    w.restart(index)?;
                }
            }
            MoveKind::KillDaemon => {
                let alias = need(&m.daemon, "daemon")?.to_owned();
                let after = m.after.ok_or_else(|| action("kill_daemon needs after"))?;
                w.node(&alias)?;
                w.arm_kill(&alias, m.key.as_deref(), after);
            }
            MoveKind::KillWorkerBeforeNextEntry => {
                let key = need(&m.key, "key")?;
                for node in &w.nodes {
                    node.fake.kill_workers(WorkerFault {
                        capability: None,
                        key: Some(key.to_owned()),
                        every: m.every,
                    });
                }
            }
            MoveKind::DelayRead => {
                let key = need(&m.key, "key")?.to_owned();
                let span = span(&m.for_)?;
                for alias in DAEMONS {
                    w.arm_delay(alias, &key, span);
                }
            }
            MoveKind::Compact => {
                let index = w.node(need(&m.daemon, "daemon")?)?;
                let next = w.nodes[index].kernel.as_ref().and_then(|k| {
                    k.operations()
                        .filter(|r| r.capability.as_str() == sw_kernel::COMPACT_CAPABILITY)
                        .filter(|r| !r.settled())
                        .find_map(|r| r.schedule.as_ref()?.next_at)
                });
                // A daemon that is down, or whose compaction is not waiting, has nothing to
                // advance to.
                if let Some(next) = next
                    && next > w.now
                {
                    w.advance(next.duration_since(w.now))?;
                }
            }
            MoveKind::LoseReceipt => {
                let key = need(&m.key, "key")?.to_owned();
                w.arm_lost_answer(&key);
            }
        }
        Ok(problems)
    }

    /// The properties across the world.
    fn check(&mut self) -> Vec<String> {
        let w = &self.w;
        let mut problems = Vec::new();
        // Intent: one Operation per identity across the daemons, each at its authority.
        let mut identities = BTreeMap::new();
        let mut starts: BTreeMap<_, usize> = BTreeMap::new();
        for index in 0..w.nodes.len() {
            let Some(kernel) = w.nodes[index].kernel.as_ref() else {
                continue;
            };
            let ledger = w.nodes[index].fake.ledger();
            let mut seen = Vec::new();
            for entry in w.entries(index) {
                if !matches!(entry.body, Body::Intent(_)) || seen.contains(&entry.operation) {
                    continue;
                }
                seen.push(entry.operation);
                let Some(record) = kernel.operation(entry.operation) else {
                    continue;
                };
                if record.capability.as_str().starts_with("kernel.") {
                    continue;
                }
                let scope = record.parent.map_or_else(
                    || Scope::root_in(record.context.clone(), record.principal.clone()),
                    Scope::Child,
                );
                let id_key = (
                    scope,
                    record.key.to_string(),
                    record.payload_digest.to_string(),
                );
                if let Some((other_node, other)) = identities.insert(id_key, (index, record.id)) {
                    problems.push(format!(
                        "intent: {other} at {} and {} at {} share parent, key {} and payload digest",
                        w.nodes[other_node].alias, record.id, w.nodes[index].alias, record.key
                    ));
                }
                let begun = kernel
                    .journal(record.id)
                    .iter()
                    .filter(|e| e.kind() == EntryKind::EffectBegun)
                    .count();
                if record.parent.is_none() && self.stale.contains(record.key.as_str()) && begun > 0
                {
                    problems.push(format!(
                        "generation: {} was submitted with a stale precondition and began an effect",
                        record.key
                    ));
                }
                if let Some(read) = record
                    .arguments
                    .get("resource_generation")
                    .and_then(Value::as_u64)
                    && begun > 0
                    && record.pinned.resource != Some(read)
                {
                    problems.push(format!(
                        "generation: {} named Generation {read} and began an effect pinned at {:?}",
                        record.key, record.pinned.resource
                    ));
                }
                // ast-grep-ignore: no-capability-literal-rust -- debt(names): sw_names::MACHINE_START_V1 here reflows the condition onto three lines, past property.rs's size limit (boundary.toml, rule 12); replace it when the file shrinks
                if record.capability.as_str() == "machine.start.v1" && record.parent.is_none() {
                    *starts
                        .entry((record.principal.to_string(), record.key.as_str().to_owned()))
                        .or_default() += ledger.count(&EffectFilter {
                        operation: Some(record.id),
                        action: None,
                    });
                }
            }
        }
        for ((principal, key), effects) in starts {
            if effects > 1 {
                problems.push(format!(
                    "provider: machine.start for {principal} {key} had {effects} effects"
                ));
            }
        }
        for name in CLIENTS {
            let Some(c) = w.clients.get(*name) else {
                continue;
            };
            for (key, at) in &c.contacts {
                if c.intents.get(key).is_some_and(|r| r.authority != *at) {
                    problems.push(format!(
                        "intent: client {name} sent {key} to an authority other than its own"
                    ));
                }
            }
            for (key, record) in &c.intents {
                for index in 0..w.nodes.len() {
                    if index != record.authority
                        && w.lookup_key(index, &record.intent.principal, &record.intent.key)
                            .is_some()
                    {
                        problems.push(format!(
                            "intent: {key} is at {}, not its persisted authority",
                            w.nodes[index].alias
                        ));
                    }
                }
            }
        }
        // Lease: one holder per resource across the daemons, and fences that never fall.
        let mut holders: BTreeMap<(ResourceKind, String), String> = BTreeMap::new();
        for node in &w.nodes {
            let Some(kernel) = node.kernel.as_ref() else {
                continue;
            };
            for lease in kernel.leases().all() {
                let resource = (lease.resource.kind, lease.resource.id.clone());
                if lease.resource.kind != ResourceKind::Busy
                    && lease.mode != sw_kernel::Mode::CompatibleRead
                    && let Some(other) = holders.insert(resource.clone(), node.alias.clone())
                    && other != node.alias
                {
                    problems.push(format!(
                        "lease: {} is held at {other} and {}",
                        lease.resource, node.alias
                    ));
                }
                let at = (
                    node.alias.clone(),
                    resource.0,
                    resource.1,
                    lease.under.is_some(),
                );
                let fence: u64 = lease.fence.to_string().parse().unwrap_or_default();
                if let Some((last_lease, last_fence)) = self.fences.get(&at) {
                    let last: u64 = last_fence.parse().unwrap_or_default();
                    if *last_lease == lease.id && fence != last {
                        problems.push(format!(
                            "lease: {} changed fence from {last} to {fence}",
                            lease.id
                        ));
                    }
                    if *last_lease != lease.id && fence <= last {
                        problems.push(format!(
                            "lease: {} at {} has fence {fence} after {last}",
                            lease.resource, node.alias
                        ));
                    }
                }
                self.fences.insert(at, (lease.id, lease.fence.to_string()));
            }
        }
        problems
    }
}

/// A submission's capability and arguments: a machine start at the machine's Generation,
/// or one behind it when stale, or a workflow on the workspace owned by `dmn_B`.
fn arguments(w: &World, what: &str, stale: bool) -> (&'static str, Map<String, Value>) {
    let mut members = Map::new();
    if what == WORKFLOW {
        members.insert("workspace".into(), json!(what));
        members.insert("owner".into(), json!("dmn_B"));
        return (crate::names::WORKFLOW_PREVIEW, members);
    }
    let generation = w
        .nodes
        .iter()
        .find_map(|n| n.fake.resource(what))
        .map_or(0, |m| m.generation.0);
    let generation = if stale {
        generation.saturating_sub(1)
    } else {
        generation
    };
    members.insert("machine".into(), json!(what));
    members.insert("resource_generation".into(), json!(generation));
    (sw_names::MACHINE_START_V1, members)
}

/// The client's persisted Intent for `key` and the Operation its authority holds for it,
/// when the client is running and can reach the authority.
fn sendable(
    w: &mut World,
    client: &str,
    key: &str,
) -> Option<(crate::world::Persisted, Option<OperationId>)> {
    let c = w.client(client);
    let record = c.intents.get(key).cloned().filter(|_| c.alive)?;
    if !w.reachable(client, record.authority) {
        return None;
    }
    w.client(client)
        .contacts
        .push((key.to_owned(), record.authority));
    let known = w.lookup_key(
        record.authority,
        &record.intent.principal,
        &record.intent.key,
    );
    Some((record, known))
}

/// The daemon holding the one root Operation under `key`.
fn root(w: &World, key: &str) -> Option<usize> {
    match w.by_key(key).as_slice() {
        [(index, id)] => {
            let record = w.nodes[*index].kernel.as_ref()?.operation(*id)?;
            record.parent.is_none().then_some(*index)
        }
        _ => None,
    }
}
