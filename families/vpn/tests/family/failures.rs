//! Every failure the Multi-VPN and Split-Tunnel Gateway family raises, captured as a golden
//! table in `tests/failures.json`. `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p sw-family-vpn`
//! rewrites it. No planted secret may ever appear in any wire error or receipt.
use crate::world;

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_core::Composition;
use sw_kernel::{
    AttemptNo, CapabilityName, Effect, EffectError, Interacted, InteractionReply, OperationId,
    Secret,
};
use sw_verb::snapshot::DirectCall;
use world::World;

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

const SECRETS: &[&str] = &[
    "planted-code-accepted",
    "planted-password-secret",
    "planted-passphrase-secret",
];

fn snapshot_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/failures.json")
}

#[derive(Debug, Clone, Copy)]
enum Path {
    Execute,
    InteractNone,
    InteractCode(&'static str),
}

async fn call(
    composition: &Composition,
    capability: &str,
    arguments: Value,
    path: Path,
) -> Result<Interacted, EffectError> {
    let decl = composition
        .registry
        .get(&CapabilityName::new(capability).expect("a name"))
        .unwrap_or_else(|| panic!("{capability} is registered"))
        .clone();
    let operation = OperationId::from_parts(Timestamp::UNIX_EPOCH, 7);
    let direct = DirectCall::new(&decl, operation, arguments).expect("a call");
    let run = async {
        match (&decl.effect, path) {
            (Effect::RepeatableRead(e) | Effect::IdempotentWrite(e), Path::Execute) => {
                e.execute(direct.call()).await.map(Interacted::Done)
            }
            (Effect::RepeatableRead(e) | Effect::IdempotentWrite(e), Path::InteractNone) => {
                e.interact(direct.call(), None).await
            }
            (Effect::RepeatableRead(e) | Effect::IdempotentWrite(e), Path::InteractCode(code)) => {
                let reply = InteractionReply {
                    attempt: AttemptNo::new(NonZeroU32::MIN),
                    request: Some("req-1".into()),
                    answered: true,
                    code: Some(Secret::new(code.into())),
                };
                e.interact(direct.call(), Some(&reply)).await
            }
            _ => unreachable!("unexpected effect class"),
        }
    };
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): direct handler call
    tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .unwrap_or_else(|_| panic!("{capability} did not answer"))
}

fn record(label: &str, capability: &str, answer: Result<Interacted, EffectError>) -> Value {
    match answer {
        Ok(Interacted::Done(receipt)) => json!({
            "case": label,
            "capability": capability,
            "outcome": "done",
            "summary": receipt.summary,
        }),
        Ok(Interacted::Ask(ask)) => json!({
            "case": label,
            "capability": capability,
            "outcome": "ask",
            "kind": format!("{:?}", ask.kind),
            "subject": ask.subject,
        }),
        Ok(Interacted::Checked(_) | Interacted::Await(_) | Interacted::Stepped(_)) => json!({
            "case": label,
            "capability": capability,
            "outcome": "other",
        }),
        Err(err) => json!({
            "case": label,
            "capability": capability,
            "outcome": "error",
            "code": format!("{:?}", err.code),
            "reason": err.reason.as_str(),
            "message": err.message,
            "retryable": err.retryable,
        }),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_is_the_snapshot_committed_and_carries_no_secret() {
    let mut rows = Vec::new();

    // 1. Without a configured store or gateway controller, verbs return SW_VPN_CONTROL.
    let no_store_world = Arc::new(World::default());
    let no_store = world::composition_without_store(&no_store_world);
    for (label, cap, args) in [
        (
            "observe profiles without store",
            "vpn.profiles.observe.v1",
            json!({}),
        ),
        (
            "discover profiles without store",
            "vpn.profiles.discover.v1",
            json!({}),
        ),
        (
            "upsert profile without store",
            "vpn.profile.upsert.v1",
            json!({"id": "work"}),
        ),
        (
            "delete profile without store",
            "vpn.profile.delete.v1",
            json!({"id": "work"}),
        ),
        (
            "read a connection log without store",
            "vpn.profile.log.v1",
            json!({"id": "work"}),
        ),
        (
            "disconnect profile without store",
            "vpn.profile.disconnect.v1",
            json!({"id": "work"}),
        ),
        (
            "switch-default without store",
            "vpn.profile.switch-default.v1",
            json!({"id": "work"}),
        ),
        (
            "reconcile gateway without controller",
            "vpn.gateway.reconcile.v1",
            json!({}),
        ),
        (
            "verify gateway without controller",
            "vpn.gateway.verify.v1",
            json!({}),
        ),
    ] {
        let ans = call(&no_store, cap, args, Path::Execute).await;
        rows.push(record(label, cap, ans));
    }

    // 2. Connect called outside interactive driver refuses cleanly.
    let world = Arc::new(World::default());
    let comp = world::composition(&world);
    rows.push(record(
        "connect outside driver",
        "vpn.profile.connect.v1",
        call(
            &comp,
            "vpn.profile.connect.v1",
            json!({"id": "work"}),
            Path::Execute,
        )
        .await,
    ));

    // 3. Invalid arguments across verbs produce SW_INTENT_ARGUMENTS / SW_VPN_INVALID_DOMAIN.
    for (label, cap, args, path) in [
        (
            "upsert invalid id",
            "vpn.profile.upsert.v1",
            json!({"id": "BAD ID!"}),
            Path::Execute,
        ),
        (
            "upsert invalid binding",
            "vpn.profile.upsert.v1",
            json!({"id": "work", "otp_binding": "../secret"}),
            Path::Execute,
        ),
        (
            "upsert invalid route",
            "vpn.profile.upsert.v1",
            json!({"id": "work", "routes": ["not-a-cidr"]}),
            Path::Execute,
        ),
        (
            "delete invalid id",
            "vpn.profile.delete.v1",
            json!({"id": "BAD"}),
            Path::Execute,
        ),
        (
            "disconnect unknown profile",
            "vpn.profile.disconnect.v1",
            json!({"id": "missing"}),
            Path::Execute,
        ),
        (
            "switch-default unknown profile",
            "vpn.profile.switch-default.v1",
            json!({"id": "missing"}),
            Path::Execute,
        ),
        (
            "connect unknown profile",
            "vpn.profile.connect.v1",
            json!({"id": "missing"}),
            Path::InteractNone,
        ),
        (
            "reconcile invalid domain",
            "vpn.gateway.reconcile.v1",
            json!({"domains": ["ts.net"]}),
            Path::Execute,
        ),
        (
            "reconcile invalid target ip",
            "vpn.gateway.reconcile.v1",
            json!({"target_ip": "not-an-ip"}),
            Path::Execute,
        ),
        (
            "verify invalid oauth binding",
            "vpn.gateway.verify.v1",
            json!({"oauth_binding": "BAD BINDING"}),
            Path::Execute,
        ),
        (
            "verify invalid canary host",
            "vpn.gateway.verify.v1",
            json!({"canary_host": "https://user:planted-url-secret@bad host/url?token=planted-query-secret"}),
            Path::Execute,
        ),
    ] {
        let ans = call(&comp, cap, args, path).await;
        rows.push(record(label, cap, ans));
    }

    // 4. Interactive connect asks for a code and settles when answered without echoing code.
    let _ = call(
        &comp,
        "vpn.profile.upsert.v1",
        json!({
            "id": "work",
            "driver": "openvpn",
            "password": "planted-password-secret",
            "passphrase": "planted-passphrase-secret",
            "mfa_mode": "otp_prompt"
        }),
        Path::Execute,
    )
    .await;
    rows.push(record(
        "connect asks for code",
        "vpn.profile.connect.v1",
        call(
            &comp,
            "vpn.profile.connect.v1",
            json!({"id": "work"}),
            Path::InteractNone,
        )
        .await,
    ));
    rows.push(record(
        "connect accepts code without echoing it",
        "vpn.profile.connect.v1",
        call(
            &comp,
            "vpn.profile.connect.v1",
            json!({"id": "work"}),
            Path::InteractCode("planted-code-accepted"),
        )
        .await,
    ));

    let mut text = serde_json::to_string_pretty(&rows).expect("snapshot");
    text.push('\n');
    for secret in SECRETS {
        assert!(
            !text.contains(secret),
            "secret {secret:?} leaked into failures snapshot"
        );
    }
    let path = snapshot_path();
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("write failures.json");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the VPN family's failures differ from tests/failures.json. Re-bless with \
         `{BLESS}=1 cargo test -p sw-family-vpn`.\nnow:\n{text}"
    );
}
