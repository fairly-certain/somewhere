//! Every failure the access family raises, as its handlers raise it today: for each site the
//! code, the reason, the message, the chain and the retry flag (development-loop-plan.md,
//! "Phase 5"), with the receipt of each success on the way, so an output's value is held too.
//! The handlers are the registry's own, driven directly with an effect call, first before the
//! grants are loaded and then after, then over core's real driver loop. The broker's answers
//! from [`Access::decide`] follow, each refusal's reason and message, since they read the
//! family's reasons. An Operation's ID is written as its placeholder. The table is
//! tests/failures.json; `SOMEWHERE_SCHEMA_BLESS=1` rewrites it, and a conversion never does.
//!
//! The `planted` feature changes the broker's answers and a bundle's grant on purpose: under
//! it the table runs until the grant of a bundle's undeclared destination, asserts that it
//! succeeds, which is the planted bug seen by the table, and stops there.
use crate::world;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::{Composer, Composition, Daemon, DriverConfig, Open, Started, driver};
use sw_family_access::{
    Access, Answer, Ask, Credential, Destination, Destinations, Settings, register,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityName, Effect, EffectError, FoldSpec, Intent, IntentKey, KernelConfig, OperationId,
    OperationState, Principal, Receipt, RngIds, Submitted,
};
use sw_verb::snapshot::DirectCall;
use world::{Secrets, destinations};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

fn snapshot_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/failures.json")
}

const BUNDLE: &str =
    "bundle:sw-kind-acme@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "access.*".into(),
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
        .expect("a digest"),
    }
}

/// What a handler of the registry answers when it is called directly.
async fn call(
    composition: &Composition,
    capability: &str,
    arguments: Value,
) -> Result<Receipt, EffectError> {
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
    let operation = OperationId::from_parts(Timestamp::UNIX_EPOCH, 7);
    // The call's provider is the declaration's, as the kernel's driver passes it.
    let direct = DirectCall::new(&decl, operation, arguments).expect("a direct call");
    let call = direct.call();
    // A handler that waits for the grants to load would hang the table, so each call is
    // bounded: a case that does not answer is a failure of the table, not a hang.
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the handler's answer to a direct call
    tokio::time::timeout(Duration::from_secs(10), handler.execute(call))
        .await
        .expect("the handler answers")
}

/// What each case answered: an error whole, or a receipt's provider, output, native answer
/// and summary.
struct Seen<'c>(&'c Composition, Vec<Value>);

impl Seen<'_> {
    async fn answer(&mut self, case: &str, capability: &str, arguments: Value) {
        match call(self.0, capability, arguments).await {
            Err(error) => self.1.push(json!({"case": case, "error": error})),
            Ok(r) => self.1.push(json!({"case": case, "receipt": {
                "provider": r.provider, "output": r.output, "native": r.native,
                "summary": r.summary, "resource_generation": r.resource_generation,
            }})),
        }
    }

    async fn fail(&mut self, case: &str, capability: &str, arguments: Value) {
        self.answer(case, capability, arguments).await;
        assert!(
            self.1.last().is_some_and(|v| v.get("error").is_some()),
            "{case}: no failure"
        );
    }

    async fn got(&mut self, case: &str, capability: &str, arguments: Value) {
        self.answer(case, capability, arguments).await;
        assert!(
            self.1.last().is_some_and(|v| v.get("receipt").is_some()),
            "{case}: no receipt"
        );
    }

    /// The broker's answer to `ask`: a refusal's reason and message, or an allowed request's
    /// base and header name. The header's value is the secret, and is never recorded.
    async fn decided(&mut self, case: &str, access: &Access, ask: Ask) {
        let answer = match access.decide(&ask).await {
            Answer::Allow { base, header } => json!({"allow": {"base": base, "header": header.0}}),
            Answer::Refuse { reason, message } => {
                json!({"refuse": {"reason": reason.to_string(), "message": message}})
            }
        };
        self.1.push(json!({"case": case, "decide": answer}));
    }
}

fn ask(principal: &str, epoch: &str, destination: &str, method: &str, path: &str) -> Ask {
    Ask {
        principal: principal.into(),
        epoch: epoch.into(),
        destination: destination.into(),
        method: method.into(),
        path: path.into(),
    }
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: "example@gate".parse::<Principal>().expect("a principal"),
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

/// The Operation `key` submits, once settled or, for a recurring read, once it read: its
/// state and its result's members.
async fn ran(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
) -> (OperationId, Value) {
    let id = match daemon
        .submit(intent(key, capability, arguments))
        .await
        .expect("submitted")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("{key} was not accepted: {other:?}"),
    };
    let mut changes = daemon.feed().changes();
    for _ in 0..400 {
        let record = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded")
            .record;
        // A recurring read never settles: its first result is what it answered.
        let read = record.retention == sw_kernel::Retention::LatestOnly && record.runs > 0;
        if matches!(record.state, OperationState::Settled(_)) || read {
            let result = record.result.as_ref().map(|r| {
                json!({"state": r.state, "summary": r.summary, "error": r.error, "output": r.output})
            });
            // How soon a recurring read runs again is the driver's, so only a settled
            // Operation's state is recorded.
            let state = if read {
                Value::Null
            } else {
                json!(format!("{:?}", record.state))
            };
            return (id, json!({"state": state, "result": result}));
        }
        daemon.tick();
        // Real time bounds only how long a wait for the next commit lasts: the clock the
        // daemon reads is the manual one, so no row's value depends on it.
        // ast-grep-ignore: no-real-timeout-in-test-files -- debt(timeout): a step waits out 25 ms when no commit follows the tick
        let _ = tokio::time::timeout(Duration::from_millis(25), changes.changed()).await;
    }
    panic!("{key} never settled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_and_receipt_is_the_table() {
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let now_clock = clock.clone();
    let secrets = Arc::new(Secrets::default());
    let access = Arc::new(Access::new(
        destinations(),
        secrets.clone(),
        Arc::new(move || now_clock.now()),
    ));
    let mut composer = Composer::new();
    register(&mut composer, Settings { follow: false }, access.clone())
        .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let mut seen = Seen(&composition, Vec::new());
    let (grant, revoke, observe) = ("access.grant.v1", "access.revoke.v1", "access.observe.v1");

    // Before the grants are loaded: only what fails before a handler waits for them.
    let early = [
        ("grant, short sequence", grant, json!([])),
        ("grant, one-member sequence", grant, json!(["a"])),
        (
            "grant, long sequence",
            grant,
            json!(["a", null, "gitlab", [], [], null, "x"]),
        ),
        ("grant, not an object", grant, json!("gitlab")),
        ("grant, null", grant, Value::Null),
        ("grant, no destination", grant, json!({"machine": "a"})),
        (
            "grant, destination of the wrong type",
            grant,
            json!({"machine": "a", "destination": 1}),
        ),
        (
            "grant, methods of the wrong type",
            grant,
            json!({"machine": "a", "destination": "gitlab", "methods": "GET"}),
        ),
        (
            "grant, a member it does not know",
            grant,
            json!({"machine": "a", "destination": "gitlab", "token": "glpat-x"}),
        ),
        (
            "grant, neither machine nor principal",
            grant,
            json!({"destination": "gitlab"}),
        ),
        (
            "grant, both machine and principal",
            grant,
            json!({"machine": "a", "principal": BUNDLE, "destination": "gitlab"}),
        ),
        (
            "grant, null machine and principal",
            grant,
            json!({"machine": null, "principal": null, "destination": "gitlab"}),
        ),
        (
            "grant, unknown destination",
            grant,
            json!({"machine": "a", "destination": "nowhere"}),
        ),
        (
            "grant, a principal that is not one",
            grant,
            json!({"principal": "nope", "destination": "gitlab"}),
        ),
        (
            "grant, a principal that is a machine",
            grant,
            json!({"principal": "machine:docker/a", "destination": "gitlab"}),
        ),
        (
            "grant, a bundle not starting",
            grant,
            json!({"principal": BUNDLE, "destination": "cloud"}),
        ),
        ("revoke, short sequence", revoke, json!([])),
        ("revoke, no destination", revoke, json!({"machine": "a"})),
        (
            "revoke, a member it does not know",
            revoke,
            json!({"machine": "a", "destination": "gitlab", "methods": ["GET"]}),
        ),
        ("revoke, not an object", revoke, json!(7)),
    ];
    for (case, capability, arguments) in early {
        seen.fail(case, capability, arguments).await;
    }
    seen.got("observe, nothing yet", observe, json!({})).await;
    seen.got("observe, members it ignores", observe, json!({"x": 1}))
        .await;
    seen.got("observe, a sequence", observe, json!([1, 2]))
        .await;
    seen.got("observe, null", observe, Value::Null).await;

    // The machines docker/a and docker/b, and int-1 on two kinds, each with a channel; a's
    // socket open at epoch e1. A bundle's process that declares one destination.
    access.machines(BTreeMap::from([
        ("machine:docker/a".to_owned(), "/ch/a1".to_owned()),
        ("machine:docker/b".to_owned(), "/ch/b1".to_owned()),
        ("machine:docker/int-1".to_owned(), "/ch/i1".to_owned()),
        ("machine:local/int-1".to_owned(), "/ch/i2".to_owned()),
    ]));
    access.opened("machine:docker/a", "e1");
    let cloud = Destination {
        name: "cloud".into(),
        base: "https://cloud.example.com".into(),
        account: "MODEL_KEY".into(),
        credential: Credential::Bearer,
        methods: vec!["GET".into(), "POST".into()],
        paths: vec!["/v1/".into()],
        allowed_hosts: Vec::new(),
        configurable_base: false,
    };
    access.declare_bundle(
        BUNDLE,
        &"a".repeat(64),
        Destinations::new(vec![cloud]).expect("the destination"),
    );
    access.opened(BUNDLE, "b1");
    access.load(&[]);

    let after = [
        (
            "grant, no channel",
            grant,
            json!({"machine": "c", "destination": "gitlab"}),
        ),
        (
            "grant, a bare name two machines end with",
            grant,
            json!({"machine": "int-1", "destination": "gitlab"}),
        ),
        (
            "grant, a method wider than the destination's",
            grant,
            json!({"machine": "a", "destination": "gitlab", "methods": ["get", "DELETE"]}),
        ),
        (
            "grant, a path wider than the destination's",
            grant,
            json!({"machine": "a", "destination": "gitlab", "paths": ["/admin"]}),
        ),
        (
            "grant, a path that climbs",
            grant,
            json!({"machine": "a", "destination": "gitlab", "paths": ["/api/v4/../../admin"]}),
        ),
        (
            "grant, a secret that cannot be read",
            grant,
            json!({"machine": "a", "destination": "proget"}),
        ),
        (
            "grant, a secret that is not text",
            grant,
            json!({"machine": "a", "destination": "binary"}),
        ),
        (
            "grant, a secret that is empty",
            grant,
            json!({"machine": "a", "destination": "blank"}),
        ),
        (
            "grant, a bundle's undeclared destination",
            grant,
            json!({"principal": BUNDLE, "destination": "gitlab"}),
        ),
        (
            "revoke, neither machine nor principal",
            revoke,
            json!({"destination": "gitlab"}),
        ),
        (
            "revoke, both machine and principal",
            revoke,
            json!({"machine": "a", "principal": BUNDLE, "destination": "gitlab"}),
        ),
    ];
    for (case, capability, arguments) in after {
        if cfg!(feature = "planted") && case == "grant, a bundle's undeclared destination" {
            // The planted bug takes access.yaml's destination for a bundle: the table sees it.
            seen.got(case, capability, arguments).await;
            return;
        }
        seen.fail(case, capability, arguments).await;
    }
    let receipts = [
        (
            "grant, a machine by its bare name",
            grant,
            json!({"machine": "a", "destination": "gitlab", "methods": ["get"]}),
        ),
        (
            "grant, a machine with every method and path",
            grant,
            json!({"machine": "docker/b", "destination": "gitlab", "methods": [], "paths": []}),
        ),
        (
            "grant, a machine with a narrower path",
            grant,
            json!({"machine": "docker/int-1", "destination": "gitlab", "paths": ["/api/v4/projects"]}),
        ),
        (
            "grant, a bundle's declared destination",
            grant,
            json!({"principal": BUNDLE, "destination": "cloud"}),
        ),
        ("observe, granted", observe, json!({})),
        (
            "revoke, a machine by its bare name",
            revoke,
            json!({"machine": "b", "destination": "gitlab"}),
        ),
        (
            "revoke, a bundle",
            revoke,
            json!({"principal": BUNDLE, "destination": "cloud"}),
        ),
        (
            "revoke, a machine never granted",
            revoke,
            json!({"machine": "zed", "destination": "gitlab"}),
        ),
        (
            "revoke, a principal of any shape",
            revoke,
            json!({"principal": "nope", "destination": "anything"}),
        ),
    ];
    for (case, capability, arguments) in receipts {
        seen.got(case, capability, arguments).await;
    }
    // docker/int-1 is deleted: its revoke finds its grant by name.
    access.machines(BTreeMap::from([
        ("machine:docker/a".to_owned(), "/ch/a1".to_owned()),
        ("machine:docker/b".to_owned(), "/ch/b1".to_owned()),
        ("machine:local/int-1".to_owned(), "/ch/i2".to_owned()),
    ]));
    seen.got(
        "revoke, a machine that is gone",
        revoke,
        json!({"machine": "int-1", "destination": "gitlab"}),
    )
    .await;

    // The broker's answers, which read the family's reasons.
    let a = "machine:docker/a";
    let answers = [
        (
            "decide, allowed",
            ask(a, "e1", "gitlab", "GET", "/api/v4/x?y=1"),
        ),
        (
            "decide, another socket",
            ask(a, "e0", "gitlab", "GET", "/api/v4/x"),
        ),
        (
            "decide, no socket",
            ask("machine:docker/b", "e1", "gitlab", "GET", "/"),
        ),
        (
            "decide, unknown destination",
            ask(a, "e1", "nowhere", "GET", "/"),
        ),
        ("decide, not granted", ask(a, "e1", "proget", "GET", "/")),
        (
            "decide, method",
            ask(a, "e1", "gitlab", "POST", "/api/v4/x"),
        ),
        ("decide, path", ask(a, "e1", "gitlab", "GET", "/admin")),
        (
            "decide, a path that climbs",
            ask(a, "e1", "gitlab", "GET", "/api/v4/../../admin"),
        ),
        (
            "decide, a revoked bundle",
            ask(BUNDLE, "b1", "cloud", "GET", "/v1/x"),
        ),
        (
            "decide, a bundle's undeclared",
            ask(BUNDLE, "b1", "gitlab", "GET", "/api/v4/x"),
        ),
    ];
    for (case, question) in answers {
        seen.decided(case, &access, question).await;
    }
    // The machine docker/a made again under its name: another channel, a new socket.
    access.machines(BTreeMap::from([(
        "machine:docker/a".to_owned(),
        "/ch/a2".to_owned(),
    )]));
    access.opened(a, "e2");
    seen.decided(
        "decide, a machine made again",
        &access,
        ask(a, "e2", "gitlab", "GET", "/api/v4/x"),
    )
    .await;
    seen.got("observe, after the answers", observe, json!({}))
        .await;

    // Over core's real driver loop: the result each Operation records.
    let dir = tempfile::tempdir().expect("a directory");
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(23)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let mut ids = Vec::new();
    let driven = [
        (
            "{GRANT}",
            "driver, grant",
            grant,
            json!({"machine": "a", "destination": "gitlab", "paths": ["/group/"]}),
        ),
        (
            "{WIDE}",
            "driver, a grant that widens",
            grant,
            json!({"machine": "a", "destination": "gitlab", "methods": ["DELETE"]}),
        ),
        (
            "{SECRET}",
            "driver, a grant whose secret cannot be read",
            grant,
            json!({"machine": "a", "destination": "proget"}),
        ),
        (
            "{REVOKE}",
            "driver, revoke",
            revoke,
            json!({"machine": "docker/a", "destination": "gitlab"}),
        ),
        ("{OBSERVE}", "driver, observe", observe, json!({})),
    ];
    for (placeholder, case, capability, arguments) in driven {
        let key = placeholder.trim_matches(['{', '}']).to_ascii_lowercase();
        let (id, answer) = ran(&daemon, &key, capability, arguments).await;
        ids.push((id.to_string(), placeholder.to_owned()));
        seen.1.push(json!({"case": case, "operation": answer}));
    }

    // A secret already held: docker/b is granted gitlab, which reads its secret, then every
    // read fails, and a second grant and a request still succeed. Then the broker's refusal of
    // a grant whose secret cannot be read, a grant read back from the log and never read.
    access.machines(BTreeMap::from([
        ("machine:docker/a".to_owned(), "/ch/a2".to_owned()),
        ("machine:docker/b".to_owned(), "/ch/b2".to_owned()),
    ]));
    access.opened("machine:docker/b", "e3");
    let b = "machine:docker/b";
    seen.got(
        "grant, a secret read now",
        grant,
        json!({"machine": "b", "destination": "gitlab", "methods": ["GET"]}),
    )
    .await;
    secrets
        .sealed
        .store(true, std::sync::atomic::Ordering::SeqCst);
    seen.got(
        "grant, a secret already held",
        grant,
        json!({"machine": "docker/b", "destination": "gitlab", "paths": ["/group/"]}),
    )
    .await;
    seen.decided(
        "decide, a secret already held",
        &access,
        ask(b, "e3", "gitlab", "GET", "/group/x"),
    )
    .await;
    access.apply(sw_family_access::GrantRow {
        key: sw_family_access::GrantRow::key_of(b, "proget"),
        kind: "grant".into(),
        principal: b.into(),
        destination: "proget".into(),
        state: "active".into(),
        methods: vec!["GET".into()],
        paths: vec!["/".into()],
        channel: Some("/ch/b2".into()),
        operation: "op_from_the_log".into(),
        at: Timestamp::UNIX_EPOCH,
    });
    seen.decided(
        "decide, a secret that cannot be read",
        &access,
        ask(b, "e3", "proget", "GET", "/"),
    )
    .await;

    let mut text = serde_json::to_string_pretty(&Value::Array(seen.1)).expect("the table");
    text.push('\n');
    // Longest first, so no ID is replaced inside another.
    ids.sort_by_key(|(id, _)| std::cmp::Reverse(id.len()));
    for (id, name) in ids {
        text = text.replace(&id, &name);
    }
    assert!(
        !text.contains("glpat-failures-secret") && !text.contains("sk-failures-model"),
        "a secret reached a failure, a receipt or a row"
    );
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(snapshot_path(), &text).expect("the table is written");
        return;
    }
    let committed = std::fs::read_to_string(snapshot_path()).unwrap_or_default();
    assert!(
        committed == text,
        "the access family's failures or receipts differ from tests/failures.json: a refusal's \
         code, reason, message and retry flag, and an output's value, are what clients read. \
         Keep them as they were.\nnow:\n{text}"
    );
}
