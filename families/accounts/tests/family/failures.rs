//! Every failure the accounts family raises, as its handlers raise it today: for each site the
//! code, the reason, the message, the chain and the retry flag (development-loop-plan.md,
//! "Phase 5"), with every receipt, check and interaction request on the way, so an output's
//! value and a request's words are held too. The handlers are the registry's own, driven
//! directly with an effect call over a scripted process runner, a scripted web and an
//! environment in memory: through the driver's path (`interact`, with each reply a login or a
//! secret can see) and the fallback a caller outside the driver gets (`execute`). The table is
//! tests/failures.json; `SOMEWHERE_SCHEMA_BLESS=1` rewrites it, and a conversion never does. No
//! secret, session key or token the world holds may appear in it.
use crate::world;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_core::Composition;
use sw_kernel::{
    CapabilityName, Effect, EffectError, Interacted, InteractionReply, InteractionRequest,
    OperationId,
};
use sw_verb::snapshot::DirectCall;
use world::{Gcloud, Merge, World, composition, locked, reply};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

/// What the world holds that must never reach the table.
const SECRETS: &[&str] = &[
    "ASIAFAILURES",
    "failures-secret-key",
    "failures-session-token",
    "glpat-answered-once",
    "glpat-from-environment",
    "glpat-in-the-log",
    "ya29.token",
    // Planted where a decoder or a check refuses or swallows them (the "secrets," rows).
    "glpat-planted-array",
    "glpat-planted-key",
    "glpat-planted-value",
    "glpat-planted-acct-list",
    "glpat-planted-sync-type",
    "glpat-planted-sync-key",
    "glpat-planted-sync-value",
    "glpat-planted-machine",
    "glpat-planted-wrong-code",
    // Direct guest merge never echoes guest stderr or stdin.
    "ASIAECHOED",
    "echoed-secret-key",
    "echoed-session-token",
];

/// Values planted where main's code already echoes them into a refusal's message, which
/// reaches the journal. The conversion keeps each as it was; they are the owner's to decide,
/// so the table records them and the no-secret assertion leaves them out:
///
/// - a field name in `values` that the account lacks: "gitlab has no field ...";
/// - a name in `secret` that is no secret field: "gitlab has no secret field ...";
/// - an `account` that is no account: "no account ... is known to Forge";
/// - 1Password's refusal whose first line echoes the item it was given, the secret in it.
const KNOWN_ECHOES: &[&str] = &[
    "glpat-echo-field-name",
    "glpat-echo-secret-name",
    "glpat-echo-account",
    "glpat-echo-store",
];

fn snapshot_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/failures.json")
}

/// What a handler of the registry answers when it is called directly: through `interact`
/// with `latest`, as the kernel's driver calls it, or through `execute` when `fallback`.
async fn call(
    composition: &Composition,
    capability: &str,
    arguments: Value,
    latest: Option<&InteractionReply>,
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
    let operation = OperationId::from_parts(Timestamp::UNIX_EPOCH, 7);
    let direct = DirectCall::new(&decl, operation, arguments).expect("a call");
    let answer = async {
        if fallback {
            handler.execute(direct.call()).await.map(Interacted::Done)
        } else {
            handler.interact(direct.call(), latest).await
        }
    };
    // Every world here answers at once; the bound only stops a handler that waits on
    // something no direct call gives it.
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the handler's answer to a direct call
    tokio::time::timeout(Duration::from_secs(30), answer)
        .await
        .unwrap_or_else(|_| panic!("{capability} did not answer a direct call"))
}

/// Every member of a request, by name: a member the kernel adds fails to compile here.
fn asked(request: &InteractionRequest) -> Value {
    let InteractionRequest {
        kind,
        subject,
        account,
        purpose,
        place,
        consumer,
        secret_path,
        request,
        expiry,
        check,
    } = request;
    json!({
        "kind": format!("{kind:?}"),
        "subject": subject,
        "account": account,
        "purpose": purpose,
        "place": format!("{place:?}"),
        "consumer": consumer,
        "secret_path": format!("{secret_path:?}"),
        "request": request,
        "expiry": format!("{expiry:?}"),
        "check": format!("{check:?}"),
    })
}

/// What each case answered: an error whole, a receipt, a check or a request.
struct Seen(Vec<Value>);

impl Seen {
    async fn answer(
        &mut self,
        case: &str,
        composition: &Composition,
        capability: &str,
        arguments: Value,
        latest: Option<&InteractionReply>,
        fallback: bool,
    ) {
        let row = match call(composition, capability, arguments, latest, fallback).await {
            Err(error) => json!({"case": case, "error": error}),
            Ok(Interacted::Done(r)) => json!({"case": case, "receipt": {
                "provider": r.provider, "output": r.output, "native": r.native, "summary": r.summary,
                "resource_generation": r.resource_generation,
            }}),
            Ok(Interacted::Checked(c)) => {
                json!({"case": case, "checked": {"output": c.output, "summary": c.summary}})
            }
            Ok(Interacted::Ask(request)) => json!({"case": case, "ask": asked(&request)}),
            Ok(other) => panic!("{case}: an answer the family never gives, {other:?}"),
        };
        self.0.push(row);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_receipt_check_and_request_is_the_table() {
    let world = Arc::new(World {
        expiration: Mutex::new(Some("2026-11-17T08:00:00Z".into())),
        gcloud: Mutex::new(Gcloud::SignedOut),
        store_writes: Mutex::new(true),
        merge: Mutex::new(Merge::ProviderFails),
        keys: Mutex::new([
            "ASIAFAILURES",
            "failures-secret-key",
            "failures-session-token",
        ]),
        store_echoes: Mutex::new(false),
        store_keeps: Mutex::new(false),
        item: Mutex::new(None),
        environment_token: Mutex::new(true),
        merged: Mutex::default(),
        shell_profiles: Mutex::default(),
        secrets_file: Mutex::new(None),
    });
    let full = composition(&world, Some("gate"), Some("example@example.com"), true);
    let bare = composition(&world, None, None, false);
    let no_cli = composition(&world, Some("gate"), None, false);
    let mut seen = Seen(Vec::new());
    let (observe, session) = ("accounts.observe.v1", "aws.session.observe.v1");
    let (set, aws_login) = ("accounts.set.v1", "aws.login.v1");
    let (gcloud_login, sync) = ("gcloud.login.v1", "aws.sync.v1");
    let unanswered = reply(false, None);
    let answered = reply(true, None);
    let delivered = reply(true, Some("glpat-answered-once"));
    let set_values = json!({"account": "gitlab", "values": {"url": "https://gitlab.example.com"}});
    let set_secret = json!({"account": "gitlab", "values": {"url": "https://gitlab.example.com"}, "secret": "token"});
    let one = json!({"machine": "int-9313"});

    // The reads, with the session expired, then valid, then with no profile.
    for (case, composition, capability, arguments, fallback) in [
        (
            "accounts.observe, expired session",
            &full,
            observe,
            json!({}),
            false,
        ),
        (
            "accounts.observe, members it ignores",
            &full,
            observe,
            json!({"x": 1}),
            false,
        ),
        (
            "accounts.observe, a sequence it ignores",
            &full,
            observe,
            json!([1]),
            true,
        ),
        (
            "accounts.observe, no profile",
            &bare,
            observe,
            json!({}),
            true,
        ),
        (
            "aws.session.observe, expired",
            &full,
            session,
            json!({}),
            false,
        ),
        (
            "aws.session.observe, members it ignores",
            &full,
            session,
            json!({"x": 1}),
            true,
        ),
        (
            "aws.session.observe, no profile",
            &bare,
            session,
            json!({}),
            false,
        ),
    ] {
        seen.answer(case, composition, capability, arguments, None, fallback)
            .await;
    }
    *locked(&world.expiration) = Some("2026-11-17T12:00:00Z".into());
    seen.answer(
        "aws.session.observe, valid",
        &full,
        session,
        json!({}),
        None,
        false,
    )
    .await;
    *locked(&world.expiration) = Some("2026-11-17T09:10:00Z".into());
    seen.answer(
        "aws.session.observe, expiring",
        &full,
        session,
        json!({}),
        None,
        false,
    )
    .await;
    *locked(&world.expiration) = None;
    seen.answer(
        "aws.session.observe, no such profile",
        &full,
        session,
        json!({}),
        None,
        false,
    )
    .await;

    // accounts.set.v1's arguments.
    for (case, arguments) in [
        ("set, not an object", json!("gitlab")),
        ("set, a sequence", json!(["gitlab"])),
        ("set, no account", json!({"values": {"url": "x"}})),
        ("set, account of the wrong type", json!({"account": 1})),
        (
            "set, a value of the wrong type",
            json!({"account": "gitlab", "values": {"url": 1}}),
        ),
        (
            "set, a member it does not know",
            json!({"account": "gitlab", "token": "x"}),
        ),
        (
            "set, an unknown account",
            json!({"account": "nowhere", "secret": "token"}),
        ),
        (
            "set, a field the account lacks",
            json!({"account": "gitlab", "values": {"colour": "red"}}),
        ),
        (
            "set, a secret value in the arguments",
            json!({"account": "gitlab", "values": {"token": "glpat-in-the-log"}}),
        ),
        (
            "set, a secret field the account lacks",
            json!({"account": "gitlab", "secret": "url"}),
        ),
        ("set, nothing to set", json!({"account": "gitlab"})),
        (
            "set, nothing to set in an empty map",
            json!({"account": "gitlab", "values": {}}),
        ),
    ] {
        seen.answer(case, &full, set, arguments.clone(), None, false)
            .await;
        seen.answer(
            &format!("{case}, fallback"),
            &full,
            set,
            arguments,
            None,
            true,
        )
        .await;
    }
    // accounts.set.v1's secret, in each state, and the store.
    seen.answer(
        "set, plain values",
        &full,
        set,
        set_values.clone(),
        None,
        false,
    )
    .await;
    seen.answer(
        "set, plain values, fallback",
        &full,
        set,
        set_values.clone(),
        None,
        true,
    )
    .await;
    seen.answer(
        "set, plain values with a reply",
        &full,
        set,
        set_values.clone(),
        Some(&delivered),
        false,
    )
    .await;
    seen.answer(
        "set, secret unasked",
        &full,
        set,
        set_secret.clone(),
        None,
        false,
    )
    .await;
    seen.answer(
        "set, secret unanswered",
        &full,
        set,
        set_secret.clone(),
        Some(&unanswered),
        false,
    )
    .await;
    seen.answer(
        "set, secret lost",
        &full,
        set,
        set_secret.clone(),
        Some(&answered),
        false,
    )
    .await;
    seen.answer(
        "set, secret delivered",
        &full,
        set,
        set_secret.clone(),
        Some(&delivered),
        false,
    )
    .await;
    seen.answer(
        "set, secret only, delivered",
        &full,
        set,
        json!({"account": "gitlab", "secret": "token"}),
        Some(&delivered),
        false,
    )
    .await;
    seen.answer(
        "set, secret, fallback",
        &full,
        set,
        set_secret.clone(),
        None,
        true,
    )
    .await;
    seen.answer(
        "set, gcloud account",
        &full,
        set,
        json!({"account": "gcloud", "values": {"account": "other@example.com"}}),
        None,
        false,
    )
    .await;
    seen.answer(
        "set, gcloud on a host with no Google account",
        &bare,
        set,
        json!({"account": "gcloud", "values": {"account": "other@example.com"}}),
        None,
        false,
    )
    .await;
    *locked(&world.store_writes) = false;
    seen.answer(
        "set, the store refuses",
        &full,
        set,
        set_values.clone(),
        None,
        false,
    )
    .await;
    seen.answer(
        "set, the store refuses the secret",
        &full,
        set,
        set_secret.clone(),
        Some(&delivered),
        false,
    )
    .await;
    *locked(&world.store_writes) = true;

    // aws.login.v1, expired, valid, missing and not configured.
    *locked(&world.expiration) = Some("2026-11-17T08:00:00Z".into());
    for (case, latest) in [
        ("aws.login, expired, unasked", None),
        ("aws.login, expired, waiting", Some(&unanswered)),
        ("aws.login, expired, answered", Some(&answered)),
    ] {
        seen.answer(case, &full, aws_login, json!({}), latest, false)
            .await;
    }
    seen.answer(
        "aws.login, members it ignores",
        &full,
        aws_login,
        json!({"x": 1}),
        None,
        false,
    )
    .await;
    seen.answer(
        "aws.login, fallback",
        &full,
        aws_login,
        json!({}),
        None,
        true,
    )
    .await;
    seen.answer(
        "aws.login, fallback, members it ignores",
        &full,
        aws_login,
        json!([1]),
        None,
        true,
    )
    .await;
    *locked(&world.expiration) = None;
    seen.answer(
        "aws.login, no such profile",
        &full,
        aws_login,
        json!({}),
        None,
        false,
    )
    .await;
    seen.answer(
        "aws.login, not configured",
        &bare,
        aws_login,
        json!({}),
        None,
        false,
    )
    .await;
    seen.answer(
        "aws.login, not configured, answered",
        &bare,
        aws_login,
        json!({}),
        Some(&answered),
        false,
    )
    .await;
    *locked(&world.expiration) = Some("2026-11-17T12:00:00Z".into());
    for (case, latest) in [
        ("aws.login, valid, unasked", None),
        ("aws.login, valid, waiting", Some(&unanswered)),
        ("aws.login, valid, answered", Some(&answered)),
    ] {
        seen.answer(case, &full, aws_login, json!({}), latest, false)
            .await;
    }
    *locked(&world.expiration) = Some("2026-11-17T09:10:00Z".into());
    seen.answer(
        "aws.login, expiring",
        &full,
        aws_login,
        json!({}),
        None,
        false,
    )
    .await;

    // gcloud.login.v1, not installed, signed out and signed in, with and without an account.
    for (state, name) in [
        (Gcloud::NotInstalled, "not installed"),
        (Gcloud::SignedOut, "signed out"),
        (Gcloud::SignedIn, "signed in"),
    ] {
        *locked(&world.gcloud) = state;
        for (composition, who) in [(&full, "an account"), (&bare, "no account")] {
            for (latest, at) in [
                (None, "unasked"),
                (Some(&unanswered), "waiting"),
                (Some(&answered), "answered"),
            ] {
                let case = format!("gcloud.login, {name}, {who}, {at}");
                seen.answer(&case, composition, gcloud_login, json!({}), latest, false)
                    .await;
            }
        }
    }
    seen.answer(
        "gcloud.login, members it ignores",
        &full,
        gcloud_login,
        json!({"x": 1}),
        None,
        false,
    )
    .await;
    seen.answer(
        "gcloud.login, fallback",
        &full,
        gcloud_login,
        json!({}),
        None,
        true,
    )
    .await;

    // aws.sync.v1's arguments, read before the session.
    *locked(&world.expiration) = Some("2026-11-17T08:00:00Z".into());
    for (case, arguments) in [
        ("sync, neither", json!({})),
        ("sync, both", json!({"machine": "int-9313", "all": true})),
        ("sync, all false and no machine", json!({"all": false})),
        ("sync, an empty machine", json!({"machine": ""})),
        ("sync, a member it does not know", json!({"machines": "x"})),
        ("sync, a member of the wrong type", json!({"machine": 1})),
        ("sync, a sequence", json!(["int-9313"])),
        ("sync, not an object", json!(null)),
    ] {
        seen.answer(case, &full, sync, arguments, None, false).await;
    }
    seen.answer(
        "sync, expired session",
        &full,
        sync,
        one.clone(),
        None,
        false,
    )
    .await;
    *locked(&world.expiration) = None;
    seen.answer(
        "sync, no such profile",
        &full,
        sync,
        one.clone(),
        None,
        false,
    )
    .await;
    seen.answer(
        "sync, not configured",
        &bare,
        sync,
        json!({"all": true}),
        None,
        false,
    )
    .await;
    *locked(&world.expiration) = Some("2026-11-17T12:00:00Z".into());
    seen.answer("sync, no provider", &no_cli, sync, one.clone(), None, false)
        .await;
    seen.answer(
        "sync, provider executor fails",
        &full,
        sync,
        one.clone(),
        None,
        false,
    )
    .await;
    *locked(&world.merge) = Merge::Empty;
    seen.answer(
        "sync, machine not found",
        &full,
        sync,
        one.clone(),
        None,
        false,
    )
    .await;
    seen.answer(
        "sync, all with no machines",
        &full,
        sync,
        json!({"all": true}),
        None,
        false,
    )
    .await;
    seen.answer(
        "sync, protected base refused",
        &full,
        sync,
        json!({"machine": "base"}),
        None,
        false,
    )
    .await;
    *locked(&world.merge) = Merge::Mixed;
    seen.answer(
        "sync, some machines",
        &full,
        sync,
        json!({"all": true}),
        None,
        false,
    )
    .await;
    seen.answer(
        "sync, some machines, fallback",
        &full,
        sync,
        json!({"all": true}),
        None,
        true,
    )
    .await;
    *locked(&world.merge) = Merge::Succeeds;
    seen.answer(
        "sync, a dry run",
        &full,
        sync,
        json!({"machine": "int-9313", "dry_run": true}),
        None,
        false,
    )
    .await;

    // Secrets where they do not belong: in members the decoders refuse, in each member of
    // set's arguments, in a wrong answer the service echoes back, and in a provider's error
    // that echoes its input. KNOWN_ECHOES names the values main's code already echoes.
    for (case, arguments) in [
        (
            "secrets, set: a secret value of the wrong type",
            json!({"account": "gitlab", "values": {"url": ["glpat-planted-array"]}}),
        ),
        (
            "secrets, set: a secret as an unknown key",
            json!({"account": "gitlab", "glpat-planted-key": "x"}),
        ),
        (
            "secrets, set: a secret in an unknown key",
            json!({"account": "gitlab", "token": "glpat-planted-value"}),
        ),
        (
            "secrets, set: a secret in an account of the wrong type",
            json!({"account": ["glpat-planted-acct-list"]}),
        ),
        (
            "secrets, set: a secret as a field name (echoed on main)",
            json!({"account": "gitlab", "values": {"glpat-echo-field-name": "x"}}),
        ),
        (
            "secrets, set: a secret in secret (echoed on main)",
            json!({"account": "gitlab", "secret": "glpat-echo-secret-name"}),
        ),
        (
            "secrets, set: a secret in account (echoed on main)",
            json!({"account": "glpat-echo-account", "secret": "token"}),
        ),
    ] {
        seen.answer(case, &full, set, arguments.clone(), None, false)
            .await;
        seen.answer(
            &format!("{case}, fallback"),
            &full,
            set,
            arguments,
            None,
            true,
        )
        .await;
    }
    *locked(&world.expiration) = Some("2026-11-17T08:00:00Z".into());
    for (case, arguments) in [
        (
            "secrets, sync: a secret in a member of the wrong type",
            json!({"machine": {"x": "glpat-planted-sync-type"}}),
        ),
        (
            "secrets, sync: a secret as an unknown key",
            json!({"glpat-planted-sync-key": true}),
        ),
        (
            "secrets, sync: a secret in an unknown key",
            json!({"token": "glpat-planted-sync-value"}),
        ),
        (
            "secrets, sync: a secret as the machine, the session expired",
            json!({"machine": "glpat-planted-machine"}),
        ),
    ] {
        seen.answer(case, &full, sync, arguments, None, false).await;
    }
    *locked(&world.expiration) = Some("2026-11-17T12:00:00Z".into());
    *locked(&world.keys) = ["ASIAECHOED", "echoed-secret-key", "echoed-session-token"];
    *locked(&world.merge) = Merge::EchoesInput;
    seen.answer(
        "secrets, sync: the merge echoes its input (never echoed)",
        &full,
        sync,
        one.clone(),
        None,
        false,
    )
    .await;
    *locked(&world.keys) = [
        "ASIAFAILURES",
        "failures-secret-key",
        "failures-session-token",
    ];
    *locked(&world.merge) = Merge::ProviderFails;
    *locked(&world.store_echoes) = true;
    let only_secret = json!({"account": "gitlab", "secret": "token"});
    seen.answer(
        "secrets, set: the store echoes the item (echoed on main)",
        &full,
        set,
        only_secret.clone(),
        Some(&reply(true, Some("glpat-echo-store"))),
        false,
    )
    .await;
    *locked(&world.store_echoes) = false;
    *locked(&world.store_keeps) = true;
    *locked(&world.environment_token) = false;
    seen.answer(
        "secrets, set: a wrong answer the service echoes back",
        &full,
        set,
        only_secret,
        Some(&reply(true, Some("glpat-planted-wrong-code"))),
        false,
    )
    .await;
    *locked(&world.store_keeps) = false;
    *locked(&world.item) = None;
    *locked(&world.environment_token) = true;

    // secrets.check.v1 and secrets.sync.v1: missing, synced, and conflicting exports (never echoing values).
    seen.answer(
        "secrets.check, missing file",
        &full,
        "secrets.check.v1",
        json!({}),
        None,
        false,
    )
    .await;
    locked(&world.shell_profiles).insert(
        ".zshenv".into(),
        "export GITLAB_ACCESS_TOKEN=glpat-planted-never-echo\nexport JENKINS_API_TOKEN=jk-secret\n"
            .into(),
    );
    seen.answer(
        "secrets.sync, extracts exported names without values",
        &full,
        "secrets.sync.v1",
        json!({}),
        None,
        false,
    )
    .await;
    seen.answer(
        "secrets.check, after sync",
        &full,
        "secrets.check.v1",
        json!({}),
        None,
        false,
    )
    .await;
    locked(&world.shell_profiles).insert(
        ".zshrc".into(),
        "export GITLAB_ACCESS_TOKEN=glpat-different-conflict\n".into(),
    );
    seen.answer(
        "secrets.sync, conflicting exports across profiles",
        &full,
        "secrets.sync.v1",
        json!({}),
        None,
        false,
    )
    .await;

    let mut text = serde_json::to_string_pretty(&Value::Array(seen.0)).expect("the table");
    text.push('\n');
    for secret in SECRETS {
        assert!(!text.contains(secret), "the table holds {secret}");
    }
    // Each known echo is recorded as main's code gives it.
    for echoed in KNOWN_ECHOES {
        assert!(text.contains(echoed), "{echoed} is no longer echoed");
    }
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(snapshot_path(), &text).expect("the table is written");
        return;
    }
    let committed = std::fs::read_to_string(snapshot_path()).unwrap_or_default();
    assert!(
        committed == text,
        "the accounts family's failures, receipts, checks or requests differ from \
         tests/failures.json: a refusal's code, reason, message and retry flag, an output's \
         value and a request's words are what clients and people read. Keep them as they \
         were.\nnow:\n{text}"
    );
}

#[test]
fn the_table_holds_no_secret_of_the_world() {
    let committed = std::fs::read_to_string(snapshot_path()).unwrap_or_default();
    for secret in SECRETS {
        assert!(
            !committed.contains(secret),
            "tests/failures.json holds {secret}"
        );
    }
}
