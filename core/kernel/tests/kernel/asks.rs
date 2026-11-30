//! Asks with deadlines, escalation and later attempts, interactions with one-time codes,
//! and saved approvals through the daemon's store (rust-r2.md, commit 8), on a real store
//! file under a manual clock.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_kernel::approval::{ApprovalStore, Stored};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityDecl, Checked, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Interacted, InteractionKind, InteractionReply, InteractionRequest, Kernel, KernelConfig,
    KernelError, OperationId, OperationIntent, Place, Principal, Receipt, RegistryBuilder, Reply,
    RngIds, SchemaDoc, SecretPath, Submitted, ViewRequest,
};

use crate::support::{block_on, key, name, person};

const ANY: &str = r#"{"type":"object"}"#;

/// A door that opens at once: the write an ask guards.
#[derive(Debug)]
struct Door;

impl Execute for Door {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "doors".into(),
                native: json!({"opened": true}),
                output: Map::new(),
                summary: "The door is open.".into(),
                resource_generation: None,
            })
        })
    }
}

/// The gateway a person types a code for: the request it asks under, whether it is
/// connected, the codes it took for its current request and those for a replaced one.
#[derive(Debug, Default)]
struct Gateway {
    request: String,
    connected: bool,
    received: Vec<String>,
    stale: u32,
}

/// `vpn.connect.v1`: asks for a code until the gateway is connected.
#[derive(Debug)]
struct Connect {
    gateway: Arc<Mutex<Gateway>>,
}

impl Execute for Connect {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::Failed,
                reason: sw_kernel::reason::SW_EFFECT_FAILED,
                message: "connect runs only as an interaction".into(),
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
        Box::pin(async move {
            let mut gateway = self.gateway.lock().expect("gateway");
            if let Some(reply) = latest
                && let Some(code) = &reply.code
            {
                if reply.request.as_deref() == Some(gateway.request.as_str()) {
                    gateway.received.push(code.expose().to_owned());
                    gateway.connected = true;
                } else {
                    gateway.stale += 1;
                }
            }
            if gateway.connected {
                return Ok(Interacted::Checked(Checked {
                    output: Map::new(),
                    summary: "The work VPN is connected.".into(),
                }));
            }
            Ok(Interacted::Ask(InteractionRequest {
                kind: InteractionKind::CodeEntry,
                subject: "work-vpn".into(),
                account: Some("vpn".into()),
                purpose: "GitLab is reached through the work VPN, which asked for a fresh code."
                    .into(),
                place: Place::App,
                consumer: Some("sw-vpnd".into()),
                secret_path: SecretPath::RequestBodyOnce,
                request: Some(gateway.request.clone()),
                expiry: SignedDuration::from_mins(5),
                check: Some(SignedDuration::from_secs(10)),
            }))
        })
    }
}

#[derive(Debug, Default)]
struct Approvals {
    saved: Mutex<Vec<SavedPattern>>,
}

impl ApprovalStore for Approvals {
    fn save<'a>(
        &'a self,
        pattern: &'a SavedPattern,
    ) -> EffectFuture<'a, Result<Stored, EffectError>> {
        Box::pin(async move {
            let mut saved = self.saved.lock().expect("approvals");
            let added = !saved.contains(pattern);
            if added {
                saved.push(pattern.clone());
            }
            Ok(Stored {
                source: "memory".into(),
                added,
            })
        })
    }
}

/// Doors ask the person, and escalate to the lead after ten minutes; the person's saved
/// approval lets the work VPN connect.
const RULES: &str = "layer: user\nversion: 1\nstatements:\n  - {id: doors-ask, when: {action: door.open.v1}, effect: ask, ask: {replies: [once, always, reject], deadline: 10m, on_expiry: escalate, escalate_to: lead@mac}}\n  - {id: safes-ask, when: {action: safe.open.v1}, effect: ask, ask: {replies: [once, reject], deadline: 10m, on_expiry: fail}}\n";

struct Daemon {
    _dir: tempfile::TempDir,
    path: PathBuf,
    kernel: Option<Kernel>,
    now: Timestamp,
    gateway: Arc<Mutex<Gateway>>,
    approvals: Arc<Approvals>,
    /// What the daemon's saved approvals file held when it last started.
    file: Vec<SavedPattern>,
    seed: u64,
}

impl Daemon {
    fn new() -> Daemon {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("swd.db");
        let mut daemon = Daemon {
            _dir: dir,
            path,
            kernel: None,
            now: "2026-11-03T15:00:00Z".parse().expect("time"),
            gateway: Arc::new(Mutex::new(Gateway {
                request: "a1b2c3".into(),
                ..Gateway::default()
            })),
            approvals: Arc::new(Approvals::default()),
            file: vec![SavedPattern {
                scope: LayerName::User,
                principal: "example@mac".into(),
                action: "vpn.*".into(),
                resources: Vec::new(),
                context: Default::default(),
            }],
            seed: 0,
        };
        daemon.open();
        daemon
    }

    fn open(&mut self) {
        self.seed += 1;
        let mut builder = RegistryBuilder::new(1);
        for (capability, effect) in [
            ("door.open.v1", Effect::IdempotentWrite(Arc::new(Door))),
            ("safe.open.v1", Effect::IdempotentWrite(Arc::new(Door))),
            (
                "vpn.connect.v1",
                Effect::IdempotentWrite(Arc::new(Connect {
                    gateway: self.gateway.clone(),
                })),
            ),
        ] {
            builder
                .register(CapabilityDecl::new(
                    name(capability),
                    SchemaDoc::parse(ANY).expect("schema"),
                    SchemaDoc::parse(ANY).expect("schema"),
                    effect,
                    "doors",
                ))
                .expect("register");
        }
        builder
            .approvals(self.approvals.clone())
            .expect("approvals");
        // The start reads the saved approvals as the store holds them now.
        let mut file = self.file.clone();
        for p in self.approvals.saved.lock().expect("approvals").iter() {
            if !file.contains(p) {
                file.push(p.clone());
            }
        }
        let policy = Policy {
            layers: vec![
                Layer::shipped("test").expect("default"),
                Layer::parse("user", RULES).expect("user"),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new("approvals", file).expect("saved"),
            evaluator: sw_digest::digest("{}").expect("fold"),
        };
        let (kernel, _) = Kernel::open(
            &self.path,
            builder.build().expect("registry"),
            policy,
            KernelConfig::default(),
            Box::new(RngIds::seeded(self.seed)),
            self.now,
        )
        .expect("open");
        self.kernel = Some(kernel);
    }

    fn crash(&mut self) {
        self.kernel = None;
    }

    fn kernel(&mut self) -> &mut Kernel {
        self.kernel.as_mut().expect("an open kernel")
    }

    /// Steps until nothing is ready.
    fn drive(&mut self) {
        for _ in 0..64 {
            let now = self.now;
            let step = self.kernel().step(now).expect("step");
            let idle = step.effects.is_empty() && step.published.is_empty();
            for request in step.effects {
                let done = block_on(request.run());
                self.kernel().effect_done(done, now).expect("effect done");
            }
            if idle {
                return;
            }
        }
        panic!("the kernel never went idle");
    }

    /// Moves the clock by `seconds`, stepping at every stored wake on the way.
    fn advance(&mut self, seconds: i64) {
        let end = self.now + SignedDuration::from_secs(seconds);
        loop {
            self.drive();
            match self.kernel().next_wake() {
                Some(at) if at <= end && at > self.now => self.now = at,
                _ => break,
            }
        }
        self.now = end;
        self.drive();
    }

    fn submit(&mut self, capability: &str, k: &str) -> OperationId {
        let now = self.now;
        let submitted = self
            .kernel()
            .submit(person(capability, k, json!({})), now)
            .expect("submit");
        self.drive();
        match submitted {
            Submitted::Accepted { operation, .. }
            | Submitted::Existing { operation }
            | Submitted::Asked { operation, .. }
            | Submitted::Delivered { operation } => operation,
        }
    }

    fn answer(
        &mut self,
        to: OperationId,
        attempt: &str,
        reply: Option<Reply>,
        code: Option<&str>,
        by: &str,
    ) -> Result<Submitted, KernelError> {
        let now = self.now;
        let by: Principal = by.parse().expect("principal");
        self.kernel().deliver(
            to,
            OperationIntent::Answer {
                key: key(attempt),
                reply,
                code: code.map(|c| sw_kernel::Secret::new(c.into())),
            },
            &by,
            now,
        )
    }

    fn record(&mut self, id: OperationId) -> sw_kernel::Operation {
        self.kernel().operation(id).cloned().expect("a record")
    }

    fn decisions(&mut self) -> Vec<Value> {
        let now = self.now;
        self.kernel()
            .view(
                ViewRequest {
                    view: "decisions".into(),
                    operation: None,
                    budget: Budget::default(),
                    offset: 0,
                    principal: None,
                    delegation: None,
                    arguments: Default::default(),
                    context: Default::default(),
                },
                now,
            )
            .expect("decisions")
            .rows
    }

    /// Every byte the store holds on disk, for the secrets check.
    fn store_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for suffix in ["", "-wal"] {
            let mut path = self.path.clone().into_os_string();
            path.push(suffix);
            bytes.extend(std::fs::read(path).unwrap_or_default());
        }
        bytes
    }
}

fn refusal(result: Result<Submitted, KernelError>) -> sw_kernel::Refusal {
    match result {
        Err(KernelError::Refused(refusal)) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn holds(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

#[test]
fn an_expired_ask_escalates_once_as_the_next_attempt_whose_answer_is_the_only_one_taken() {
    let mut d = Daemon::new();
    let door = d.submit("door.open.v1", "door-1");
    assert_eq!(d.record(door).state.as_str(), "waiting");
    // The wait journals its subjects as the fixtures do, each an object, and names the
    // attempt as attempt:<operation>/attempt-<n>; an answer keyed any other way is refused.
    let wait = d
        .kernel()
        .journal(door)
        .iter()
        .find(|e| {
            matches!(
                e.body,
                sw_kernel::Body::Admitted(sw_kernel::Admitted::Wait { .. })
            )
        })
        .cloned()
        .expect("the wait");
    let journaled = serde_json::to_value(&wait).expect("an entry");
    assert_eq!(
        journaled["subjects"],
        json!([{"subject": format!("attempt:{door}/attempt-1"), "satisfied": false}])
    );
    for wrong in ["1", "attempt1", "attempt-01", "attempt-0"] {
        let refused = refusal(d.answer(door, wrong, Some(Reply::Once), None, "example@mac"));
        assert_eq!(refused.reason.as_str(), "SW_INTENT_ATTEMPT_KEY", "{wrong}");
    }
    let rows = d.decisions();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["answer_key"], "attempt-1");
    assert_eq!(rows[0]["on_expiry"], "escalate");
    assert_eq!(rows[0]["escalate_to"], "lead@mac");
    assert_eq!(rows[0]["save_pattern"], "door.open.v1 for example@mac");

    d.advance(10 * 60);
    let record = d.record(door);
    assert_eq!(record.state.as_str(), "waiting", "escalated, not failed");
    let rows = d.decisions();
    assert_eq!(rows[0]["answer_key"], "attempt-2");
    assert_eq!(rows[0]["to"], "lead@mac");
    assert_eq!(rows[0]["on_expiry"], "deny");

    let late = refusal(d.answer(door, "attempt-1", Some(Reply::Once), None, "example@mac"));
    assert_eq!(late.code, Code::AttemptSuperseded);
    assert_eq!(late.reason.as_str(), "SW_INTENT_ATTEMPT_SUPERSEDED");
    let not_theirs = refusal(d.answer(door, "attempt-2", Some(Reply::Once), None, "example@mac"));
    assert_eq!(
        not_theirs.code,
        Code::DecisionDenied,
        "the escalation person answers it"
    );
    let stranger = refusal(d.answer(door, "attempt-2", Some(Reply::Once), None, "eve@mac"));
    assert_eq!(stranger.code, Code::DecisionDenied);
    d.answer(door, "attempt-2", Some(Reply::Once), None, "lead@mac")
        .expect("the lead answers");
    d.drive();
    assert_eq!(d.record(door).state.as_str(), "succeeded");
    assert!(d.decisions().is_empty());

    // An escalated ask nobody answers is denied at its own deadline.
    let ignored = d.submit("door.open.v1", "door-2");
    d.advance(20 * 60);
    let record = d.record(ignored);
    assert_eq!(record.state.as_str(), "failed");
    let error = record.result.and_then(|r| r.error).expect("an error");
    assert_eq!(error.code, Code::DecisionDenied);
    assert_eq!(error.reason.as_str(), "SW_DECISION_EXPIRED");

    // fail ends it failed at the first deadline, with no escalation.
    let safe = d.submit("safe.open.v1", "safe-1");
    d.advance(10 * 60);
    let error = d
        .record(safe)
        .result
        .and_then(|r| r.error)
        .expect("an error");
    assert_eq!(error.code, Code::Failed);
    assert_eq!(error.reason.as_str(), "SW_DECISION_EXPIRED");
}

#[test]
fn an_always_reply_is_saved_by_its_own_operation_and_survives_a_restart_before_it_ran() {
    let mut d = Daemon::new();
    let door = d.submit("door.open.v1", "door-1");
    d.answer(door, "attempt-1", Some(Reply::Always), None, "example@mac")
        .expect("always");
    // The process stops before the save ran: the reply and the save are in the log only.
    d.crash();
    assert!(d.approvals.saved.lock().expect("approvals").is_empty());
    d.open();
    d.drive();
    assert_eq!(d.record(door).state.as_str(), "succeeded");
    let saved = d.approvals.saved.lock().expect("approvals").clone();
    assert_eq!(saved.len(), 1, "the save recovered and reached the store");
    let save = d
        .kernel()
        .by_key(
            &sw_kernel::Scope::root("example@mac".parse().expect("principal")),
            &key(&format!("approval-{door}-attempt-1")),
        )
        .expect("the save's Operation");
    let record = d.record(save);
    assert_eq!(record.state.as_str(), "succeeded");
    assert!(
        record.receipts.is_empty(),
        "the save writes the daemon's own file, not a provider's state: no receipt"
    );
    assert_eq!(saved[0].action, "door.open.v1");
    assert!(
        d.kernel().policy().saved.patterns().contains(&saved[0]),
        "the policy holds it again"
    );
    // After a restart the store's file is read, and the next door opens without asking.
    d.crash();
    d.open();
    let again = d.submit("door.open.v1", "door-2");
    assert_eq!(d.record(again).state.as_str(), "succeeded");
    // A client cannot submit the save itself.
    let now = d.now;
    let direct = d.kernel().submit(
        person(
            "kernel.approval.save.v1",
            "save",
            json!({"operation": door.to_string(), "answer": "attempt-1", "pattern": {"scope": "user", "principal": "example@mac", "action": "safe.*"}}),
        ),
        now,
    );
    assert_eq!(refusal(direct).reason.as_str(), "SW_CAPABILITY_KERNEL");
}

#[test]
fn an_interactions_code_goes_once_to_the_current_request_and_never_reaches_the_store() {
    let mut d = Daemon::new();
    let connect = d.submit("vpn.connect.v1", "connect-1");
    let record = d.record(connect);
    assert_eq!(record.state.as_str(), "waiting");
    let state = record.interaction.expect("an interaction");
    assert_eq!(state.attempt.key(), "attempt-1");
    assert_eq!(state.raised.request.as_deref(), Some("a1b2c3"));
    let rows = d.decisions();
    assert_eq!(rows[0]["answer_key"], "attempt-1");
    assert_eq!(rows[0]["on_expiry"], "fail");
    assert_eq!(rows[0]["interaction"]["kind"], "code_entry");

    let none = refusal(d.answer(connect, "attempt-1", None, None, "example@mac"));
    assert_eq!(none.reason.as_str(), "SW_INTENT_ARGUMENTS");
    let never = refusal(d.answer(connect, "attempt-2", None, Some("1"), "example@mac"));
    assert_eq!(never.code, Code::AttemptSuperseded);
    let agent = refusal(d.answer(connect, "attempt-1", None, Some("1"), "agent:claude/run-9"));
    assert_eq!(agent.code, Code::DecisionDenied);

    // The gateway replaces its request as the person answers the old one.
    d.gateway.lock().expect("gateway").request = "d4e5f6".into();
    d.answer(connect, "attempt-1", None, Some("111111"), "example@mac")
        .expect("answered");
    d.drive();
    let state = d.record(connect).interaction.expect("an interaction");
    assert_eq!(state.attempt.key(), "attempt-2", "the next attempt");
    assert_eq!(state.raised.request.as_deref(), Some("d4e5f6"));
    assert_eq!(d.gateway.lock().expect("gateway").stale, 1);
    let replaced = refusal(d.answer(connect, "attempt-1", None, Some("111112"), "example@mac"));
    assert_eq!(replaced.code, Code::AttemptSuperseded);

    // A check without an answer keeps the attempt and its deadline.
    d.advance(30);
    let kept = d.record(connect).interaction.expect("an interaction");
    assert_eq!(kept.attempt, state.attempt);
    assert_eq!(kept.deadline, state.deadline);

    d.answer(connect, "attempt-2", None, Some("222222"), "example@mac")
        .expect("answered");
    d.drive();
    let record = d.record(connect);
    assert_eq!(record.state.as_str(), "succeeded");
    assert!(
        record.receipts.is_empty(),
        "a checked step records no receipt"
    );
    assert_eq!(d.gateway.lock().expect("gateway").received, ["222222"]);
    let again = refusal(d.answer(connect, "attempt-2", None, Some("333333"), "example@mac"));
    assert_eq!(again.code, Code::AttemptSuperseded);
    let bytes = d.store_bytes();
    for secret in ["111111", "111112", "222222", "333333"] {
        assert!(!holds(&bytes, secret), "the store holds {secret}");
    }
}

#[test]
fn a_restart_loses_a_held_code_and_an_unanswered_attempt_times_out() {
    let mut d = Daemon::new();
    let connect = d.submit("vpn.connect.v1", "connect-1");
    d.answer(connect, "attempt-1", None, Some("444444"), "example@mac")
        .expect("answered");
    d.crash();
    d.open();
    d.drive();
    let record = d.record(connect);
    assert_eq!(record.state.as_str(), "waiting");
    let state = record.interaction.expect("an interaction");
    assert_eq!(
        state.attempt.key(),
        "attempt-2",
        "the code was lost, so it asks again"
    );
    assert!(d.gateway.lock().expect("gateway").received.is_empty());
    assert!(!holds(&d.store_bytes(), "444444"));

    d.advance(5 * 60);
    let record = d.record(connect);
    assert_eq!(record.state.as_str(), "failed");
    let error = record.result.and_then(|r| r.error).expect("an error");
    assert_eq!(error.code, Code::Timeout);
    assert_eq!(error.reason.as_str(), "SW_INTERACTION_EXPIRED");
}
