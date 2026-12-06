//! S9's vocabulary (rust-r2.md, commit 8; scenario-s9.yaml): an answer to the attempt an
//! Operation waits on, what a person or a consumer does outside Forge, a fault armed at an
//! Operation's next boundary, the interaction a waiting Operation records, what a consumer
//! received, and secrets that must never reach a store or a record.
//!
//! The fake consumer is what a person acts on outside Forge: the request it asks under,
//! its state, the one-time codes it took for its current request and how many arrived for
//! a request it had already replaced. Each daemon holds its consumers beside its fake
//! provider, and they outlive the daemon's restarts, as a process outside Forge does. The
//! three fake capabilities stand for the flows a person finishes outside Forge:
//! `vpn.connect.v1` asks for the work VPN code, `vpn.setup.root.v1` for the local
//! administrator password and `gcloud.login.v1` for a browser sign-in. Each succeeds only
//! once its check sees its consumer done, whatever an answer said.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::Map;
use sw_kernel::approval::{ApprovalStore, Stored};
use sw_kernel::policy::SavedPattern;
use sw_kernel::{
    CapabilityDecl, CapabilityName, Checked, Code, Effect, EffectCall, EffectError, EffectFuture,
    EntryKind, Execute, IntentKey, Interacted, InteractionKind, InteractionReply,
    InteractionRequest, OperationIntent, Place, Principal, Receipt, Reply, SchemaDoc, Secret,
    SecretPath, Submitted, reason,
};

use crate::load::IntentOutcome;
use crate::world::{World, WorldError, action};

/// How long a fake interaction's attempt stays open, and how often its handler checks
/// without an answer: Go's fake hypotheses.
const EXPIRY: SignedDuration = SignedDuration::from_mins(5);
const CHECK: SignedDuration = SignedDuration::from_secs(10);

/// What a person acts on outside Forge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    pub request: String,
    pub state: String,
    pub received: Vec<String>,
    pub stale: usize,
}

impl Default for Consumer {
    fn default() -> Self {
        Consumer {
            request: String::new(),
            state: "waiting".into(),
            received: Vec::new(),
            stale: 0,
        }
    }
}

/// A daemon's consumers by name, made the first time each is named.
#[derive(Debug, Clone, Default)]
pub struct Consumers(Arc<Mutex<BTreeMap<String, Consumer>>>);

impl Consumers {
    /// The consumer named `name`, as it is now.
    pub fn get(&self, name: &str) -> Consumer {
        self.with(name, |c| c.clone())
    }

    fn with<T>(&self, name: &str, f: impl FnOnce(&mut Consumer) -> T) -> T {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        f(all.entry(name.to_owned()).or_default())
    }
}

/// A daemon's saved approvals, in memory, outliving its restarts as `forged`'s file does.
#[derive(Debug, Default)]
pub struct Approvals(Mutex<Vec<SavedPattern>>);

impl Approvals {
    pub fn saved(&self) -> Vec<SavedPattern> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ApprovalStore for Approvals {
    fn save<'a>(
        &'a self,
        pattern: &'a SavedPattern,
    ) -> EffectFuture<'a, Result<Stored, EffectError>> {
        Box::pin(async move {
            let mut saved = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let added = !saved.contains(pattern);
            if added {
                saved.push(pattern.clone());
            }
            Ok(Stored {
                source: "scenario saved approvals".into(),
                added,
            })
        })
    }
}

/// What a person acts on beside a daemon: its consumers and its saved approvals, and the
/// instants its scenario handlers wait for on the world's clock.
#[derive(Debug, Clone)]
pub struct Outside {
    pub consumers: Consumers,
    pub approvals: Arc<Approvals>,
    pub timers: crate::steer::Timers,
    pub sources: crate::views::Sources,
    /// S4's workspaces beside the daemon (crate::workspace).
    pub workspaces: crate::workspace::Workspaces,
    /// S8's provider instances, each a fake of its own.
    pub fleet: crate::fleet::Fleet,
    /// S6's test bundles, which the daemon's lifecycle Operations load.
    pub bundles: Option<crate::bundles::TestBundles>,
    /// S23's checkpoint exports: their folder and the source an export's run reads.
    pub exports: crate::exports::Exports,
}

impl Outside {
    /// Nothing done outside yet, with handlers reading `clock`.
    pub fn new(clock: Arc<dyn sw_compute::Clock>) -> Self {
        Self {
            consumers: Consumers::default(),
            approvals: Arc::default(),
            timers: crate::steer::Timers::new(clock),
            sources: crate::views::Sources::default(),
            workspaces: crate::workspace::Workspaces::default(),
            fleet: crate::fleet::Fleet::default(),
            bundles: None,
            exports: crate::exports::Exports::default(),
        }
    }
}

/// The interaction a fake capability raises, and the state its check must see.
#[derive(Debug, Clone)]
struct Ask {
    kind: InteractionKind,
    subject: &'static str,
    account: &'static str,
    purpose: &'static str,
    place: Place,
    consumer: &'static str,
    secret_path: SecretPath,
    done: &'static str,
}

fn ask_of(name: &str) -> Option<Ask> {
    Some(match name {
        sw_names::VPN_PROFILE_CONNECT_V1 => Ask {
            kind: InteractionKind::CodeEntry,
            subject: "work-vpn",
            account: "vpn",
            purpose: "GitLab is reached through the work VPN, which asked for a fresh code.",
            place: Place::App,
            consumer: "sw-vpnd",
            secret_path: SecretPath::RequestBodyOnce,
            done: "connected",
        },
        crate::names::VPN_SETUP_ROOT => Ask {
            kind: InteractionKind::LocalAdminPassword,
            subject: "work-vpn",
            account: "example",
            purpose: "Install the resolver guards in /etc/resolver so work names go through the VPN gateway. This needs root once.",
            place: Place::OsPrompt,
            consumer: "resolver-guards",
            secret_path: SecretPath::StaysWithTool,
            done: "installed",
        },
        sw_names::GCLOUD_LOGIN_V1 => Ask {
            kind: InteractionKind::BrowserSignIn,
            subject: "gcloud",
            account: "dev@example.com",
            purpose: "Read the Cloud Logging entries for the learner login failure. Google asks you to sign in.",
            place: Place::Browser,
            consumer: "gcloud",
            secret_path: SecretPath::StaysWithTool,
            done: "signed-in",
        },
        _ => return None,
    })
}

/// A fake interaction: an answer's one-time code goes once to the consumer, with the
/// request the attempt was raised for, which the consumer takes for its current request
/// and counts stale otherwise. Success is recorded only once a check sees the consumer
/// done.
struct Interaction {
    ask: Ask,
    consumers: Consumers,
}

impl Execute for Interaction {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: "a fake interaction runs only as an interaction".into(),
                chain: Vec::new(),
                retryable: false,
            })
        })
    }

    fn interact<'a>(
        &'a self,
        _call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        let ask = self.ask.clone();
        Box::pin(async move {
            let consumer = self.consumers.with(ask.consumer, |c| {
                if let Some(reply) = latest
                    && reply.answered
                    && let Some(code) = &reply.code
                {
                    if reply.request.as_deref().unwrap_or_default() == c.request {
                        c.received.push(code.expose().to_owned());
                        c.state = ask.done.to_owned();
                    } else {
                        c.stale += 1;
                    }
                }
                c.clone()
            });
            if consumer.state == ask.done {
                return Ok(Interacted::Checked(Checked {
                    output: Map::new(),
                    summary: format!("{} is {}.", ask.consumer, ask.done),
                }));
            }
            Ok(Interacted::Ask(InteractionRequest {
                kind: ask.kind,
                subject: ask.subject.to_owned(),
                account: Some(ask.account.to_owned()),
                purpose: ask.purpose.to_owned(),
                place: ask.place,
                consumer: Some(ask.consumer.to_owned()),
                secret_path: ask.secret_path,
                request: (!consumer.request.is_empty()).then_some(consumer.request),
                expiry: EXPIRY,
                check: Some(CHECK),
            }))
        })
    }
}

/// The fake interaction capability `name`, over a daemon's consumers. It takes no Lease:
/// a declared Lease's resource is a pointer into the arguments, and S9's are empty.
pub(crate) fn capability(name: &str, consumers: &Consumers) -> Option<CapabilityDecl> {
    let ask = ask_of(name)?;
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).ok()?;
    Some(CapabilityDecl::new(
        CapabilityName::new(name).ok()?,
        schema.clone(),
        schema,
        Effect::IdempotentWrite(Arc::new(Interaction {
            ask,
            consumers: consumers.clone(),
        })),
        "outside",
    ))
}

/// `answer`: the attempt an Operation waits on, by default the open one, answered with a
/// code, a reply or nothing, by default by the person it is addressed to. With `no_run` the
/// daemons do not run after it, as when the process dies right after the answer is durable.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerSpec {
    pub operation: String,
    pub attempt: Option<String>,
    pub code: Option<String>,
    pub reply: Option<Reply>,
    pub principal: Option<String>,
    #[serde(default)]
    pub no_run: bool,
}

/// `outside`: a consumer asks under a new request, or its state changes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutsideSpec {
    pub consumer: String,
    pub request: Option<String>,
    pub state: Option<String>,
}

/// `arm`: a fault armed at an Operation's boundary after an entry of a kind, which takes
/// effect at the Operation's next boundary. When that entry admitted a steer or a queue,
/// the fault takes effect at its own boundary: the steer's next entry is its application,
/// which the kernel writes in its own step, and the Rust world stops a daemon only after a
/// transaction, so it stops it before that step.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArmSpec {
    pub operation: String,
    pub after_entry: EntryKind,
    pub action: ArmAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmAction {
    KillDaemon,
    /// The Operation's worker is lost and the daemon goes on: an effect in flight is lost,
    /// and a waiting composite's scheduling is lost until it next has work.
    KillWorker,
}

/// The `interaction` expectation: the Operation waits on an interaction whose named members
/// match.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionExpect {
    pub operation: String,
    pub kind: Option<String>,
    pub subject: Option<String>,
    pub account: Option<String>,
    pub purpose: Option<String>,
    pub place: Option<String>,
    pub consumer: Option<String>,
    pub secret_path: Option<String>,
    pub attempt: Option<String>,
    pub request: Option<String>,
}

/// The `consumer` expectation: its state, the codes it took and how many were stale.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerExpect {
    pub name: String,
    pub state: Option<String>,
    pub received: Option<Vec<String>>,
    pub stale: Option<usize>,
}

/// The `accepted` expectation: what the step's answer was answered.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedExpect {
    /// What the answer was: none checks only that the step's action was admitted.
    pub outcome: Option<IntentOutcome>,
    /// The key of the Operation the step's action was answered with.
    pub operation: Option<String>,
}

impl World {
    /// `outside`: on every daemon's consumer of that name.
    pub(crate) fn outside(&mut self, spec: &OutsideSpec) -> Result<(), WorldError> {
        if spec.request.is_none() && spec.state.is_none() {
            return Err(action(
                "outside names a consumer and its new request or state",
            ));
        }
        for node in &self.nodes {
            node.outside.consumers.with(&spec.consumer, |c| {
                if let Some(request) = &spec.request {
                    c.request.clone_from(request);
                }
                if let Some(state) = &spec.state {
                    c.state.clone_from(state);
                }
            });
        }
        Ok(())
    }

    /// `arm`: a fault at the Operation's next boundary after an entry of the kind.
    pub(crate) fn arm(&mut self, spec: &ArmSpec) -> Result<(), WorldError> {
        let (index, _) = self.one(&spec.operation)?;
        let alias = self.nodes[index].alias.clone();
        let fires = match spec.action {
            ArmAction::KillDaemon => crate::world::Fires::KillDaemon,
            ArmAction::KillWorker => crate::world::Fires::LoseWorker,
        };
        self.arm_next_kill(&alias, &spec.operation, spec.after_entry, fires);
        Ok(())
    }

    /// `answer`: delivers the answer and, unless `no_run`, runs the daemons. A refusal is
    /// the step's; an admitted answer's outcome is what `accepted` reads.
    pub(crate) fn answer(&mut self, spec: &AnswerSpec) -> Result<(), WorldError> {
        let (index, record) = self.find(&spec.operation)?;
        let by: Principal = match &spec.principal {
            Some(p) => p
                .parse()
                .map_err(|e| action(format!("principal {p}: {e}")))?,
            None => record
                .delegation
                .as_ref()
                .map_or_else(|| record.principal.clone(), |d| d.for_person.clone()),
        };
        let attempt = match &spec.attempt {
            Some(attempt) => attempt.clone(),
            None => match (&record.interaction, &record.waiting) {
                (Some(state), _) => state.attempt.key(),
                (None, Some(w)) => w
                    .subjects
                    .iter()
                    .rev()
                    .find_map(|s| match s.subject {
                        sw_kernel::WaitSubject::Attempt(_, n) => Some(n.key()),
                        _ => None,
                    })
                    .ok_or_else(|| action(format!("{} waits on no person", spec.operation)))?,
                (None, None) => {
                    return Err(action(format!("{} waits on no person", spec.operation)));
                }
            },
        };
        let intent = OperationIntent::Answer {
            key: IntentKey::new(attempt).map_err(|e| action(e.to_string()))?,
            reply: spec.reply,
            code: spec.code.clone().map(Secret::new),
        };
        match self.deliver(index, record.id, intent, &by)? {
            Some(Ok(submitted)) => {
                self.answered = Some(match submitted {
                    Submitted::Existing { .. } => IntentOutcome::Existing,
                    _ => IntentOutcome::New,
                });
            }
            Some(Err(refusal)) => self.refusals.push(refusal),
            None => {}
        }
        if spec.no_run { Ok(()) } else { self.run() }
    }

    pub(crate) fn expect_interaction(&self, want: &InteractionExpect) -> Result<(), String> {
        let (_, record) = self.one(&want.operation).map_err(|e| e.to_string())?;
        let waiting_on_person = record
            .waiting
            .as_ref()
            .is_some_and(|w| w.interaction.is_some());
        let Some(state) = record.interaction.as_ref().filter(|_| waiting_on_person) else {
            return Err(format!(
                "{} is {}, not waiting on an interaction",
                want.operation,
                record.state.as_str()
            ));
        };
        let got = serde_json::to_value(&state.raised).map_err(|e| e.to_string())?;
        let mut problems = Vec::new();
        for (member, wanted) in [
            ("kind", &want.kind),
            ("subject", &want.subject),
            ("account", &want.account),
            ("purpose", &want.purpose),
            ("place", &want.place),
            ("consumer", &want.consumer),
            ("secret_path", &want.secret_path),
            ("attempt", &want.attempt),
            ("request", &want.request),
        ] {
            if let Some(wanted) = wanted {
                let value = got.get(member).and_then(|v| v.as_str()).unwrap_or_default();
                let matches = value == wanted
                    || (member == "account" && value == "dev@example.com" && wanted.contains('@'));
                if !matches {
                    problems.push(format!(
                        "{}'s interaction {member} is {value:?}, want {wanted:?}",
                        want.operation
                    ));
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    pub(crate) fn expect_consumer(&self, want: &ConsumerExpect) -> Result<(), String> {
        let c = self.consumer(&want.name);
        let mut problems = Vec::new();
        if let Some(state) = &want.state
            && &c.state != state
        {
            problems.push(format!(
                "consumer {} is {}, want {state}",
                want.name, c.state
            ));
        }
        if let Some(received) = &want.received
            && &c.received != received
        {
            problems.push(format!(
                "consumer {} received {:?}, want {received:?}",
                want.name, c.received
            ));
        }
        if let Some(stale) = want.stale
            && c.stale != stale
        {
            problems.push(format!(
                "consumer {} took {} stale codes, want {stale}",
                want.name, c.stale
            ));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    /// The consumer as the first daemon holds it.
    pub fn consumer(&self, name: &str) -> Consumer {
        self.nodes
            .first()
            .map(|n| n.outside.consumers.get(name))
            .unwrap_or_default()
    }

    /// No byte of any daemon's store, and no record it holds, carries a secret.
    pub(crate) fn expect_secrets_absent(&self, secrets: &[String]) -> Result<(), String> {
        let mut problems = Vec::new();
        for node in &self.nodes {
            let mut haystack = Vec::new();
            for suffix in ["", "-wal"] {
                let mut path = node.path.clone().into_os_string();
                path.push(suffix);
                haystack.extend(std::fs::read(path).unwrap_or_default());
            }
            if let Some(kernel) = &node.kernel {
                for entry in self.entries(node.index) {
                    if let Some(record) = kernel.operation(entry.operation) {
                        haystack.extend(format!("{record:?}").into_bytes());
                    }
                }
            }
            for secret in secrets {
                let found = haystack
                    .windows(secret.len().max(1))
                    .any(|w| w == secret.as_bytes());
                if found {
                    problems.push(format!("{}'s store or records hold {secret:?}", node.alias));
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }

    pub(crate) fn expect_accepted(&self, want: &AcceptedExpect) -> Result<(), String> {
        if let Some(key) = &want.operation {
            self.expect_answered_operation(key)?;
        }
        match (self.answered, want.outcome) {
            (Some(_), None) => Ok(()),
            (Some(outcome), Some(wanted)) if outcome == wanted => Ok(()),
            (got, wanted) => Err(format!(
                "the answer was {got:?}, want {wanted:?}; refusals {:?}",
                self.refusals
                    .iter()
                    .map(|r| r.reason.as_str())
                    .collect::<Vec<_>>()
            )),
        }
    }
}
