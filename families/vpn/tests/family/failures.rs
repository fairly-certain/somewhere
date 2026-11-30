//! Every failure the VPN family raises, as its handlers raise it today: for each site the
//! code, the reason, the message, the chain and the retry flag (development-loop-plan.md,
//! "Phase 5"), with every receipt, check and interaction request on the way, its provider
//! included, so an output's value and a request's words are held too. The handlers are the
//! registry's own, called directly with an effect call whose provider is worked out from the
//! declaration as the kernel's driver does, over the fake world in `world`: through the
//! driver's path (`interact`, with each reply a code or an answer can carry) and the fallback
//! a caller outside the driver gets (`execute`). The table is tests/failures.json;
//! `SOMEWHERE_SCHEMA_BLESS=1` rewrites it, and a conversion never does. No code the world or a
//! caller gives may appear in it, except where main's code already echoes one.
use crate::world;

use std::num::NonZeroU32;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_core::Composition;
use sw_family_vpn::Placement;
use sw_kernel::{
    AttemptNo, CapabilityName, Effect, EffectError, Interacted, InteractionReply,
    InteractionRequest, OperationId, Secret,
};
use sw_verb::snapshot::DirectCall;
use world::{CodeAnswer, FixAnswer, RulePost, Socket, Ssh, UpgradeAnswer, World, locked};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

/// What must never reach the table: codes the person gave, a password answered at the
/// terminal, and what a caller put in arguments the family never reads.
const SECRETS: &[&str] = &[
    "planted-code-accepted",
    "planted-code-refused",
    "planted-code-stale",
    "planted-code-in-arguments",
    "planted-admin-password",
    "planted-switch-arguments",
    "planted-setup-arguments",
    "planted-check-arguments",
    "planted-upgrade-member",
    "planted-rule-member",
];

/// Values planted where main's code already echoes them into a refusal's message, which
/// reaches the journal. The conversion keeps each as it was; they are the owner's to decide,
/// so the table records them and the no-secret assertion leaves them out:
///
/// - the gateway's refusal of a code, in its own words, which may quote the code;
/// - the native gateway's answer to a failed control request, its body up to 400 characters;
/// - `sw-vpnd`'s last line of standard error over Tailscale SSH, under 300 characters;
/// - a rule's name or action that does not read, quoted;
/// - an upgrade's binary path that is not absolute and clean, quoted.
const KNOWN_ECHOES: &[&str] = &[
    "echo-code-gateway",
    "echo-code-native-body",
    "echo-code-ssh",
    "Echo-Rule-Name",
    "Echo-Rule-Action",
    "Echo-Binary-Path",
];

fn snapshot_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/failures.json")
}

/// A reply to the request the handler last raised.
#[derive(Debug, Clone, Copy)]
enum Reply {
    None,
    /// Woken to check, with no answer.
    Checked,
    /// Answered with no code.
    Answered,
    /// Answered with a code.
    Code(&'static str),
}

impl Reply {
    fn reply(self) -> Option<InteractionReply> {
        let reply = |answered, code: Option<&str>| InteractionReply {
            attempt: AttemptNo::new(NonZeroU32::MIN),
            request: Some("req-1".into()),
            answered,
            code: code.map(|c| Secret::new(c.into())),
        };
        match self {
            Reply::None => None,
            Reply::Checked => Some(reply(false, None)),
            Reply::Answered => Some(reply(true, None)),
            Reply::Code(code) => Some(reply(true, Some(code))),
        }
    }
}

/// How a case calls the handler.
#[derive(Debug, Clone, Copy)]
enum Path {
    /// `execute`, as the driver runs a plain verb and as a caller outside the driver runs
    /// any verb.
    Execute,
    /// `interact`, as the driver runs an interactive verb.
    Interact(Reply),
}

/// What a handler of the registry answers when it is called directly.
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
    let answer = async {
        match (&decl.effect, path) {
            (Effect::ReconcilableWrite(h), Path::Execute) => {
                h.execute(direct.call()).await.map(Interacted::Done)
            }
            (Effect::ReconcilableWrite(h), Path::Interact(reply)) => {
                h.interact(direct.call(), reply.reply().as_ref()).await
            }
            (
                Effect::RepeatableRead(h) | Effect::IdempotentWrite(h) | Effect::NonReplayable(h),
                Path::Execute,
            ) => h.execute(direct.call()).await.map(Interacted::Done),
            (
                Effect::RepeatableRead(h) | Effect::IdempotentWrite(h) | Effect::NonReplayable(h),
                Path::Interact(reply),
            ) => h.interact(direct.call(), reply.reply().as_ref()).await,
        }
    };
    // Every world here answers at once and the clock moves past each sleep; the bound only
    // stops a handler that waits on something no direct call gives it.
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

/// One case: its name, the placement, whether the computer keeps resolver guards, whether
/// swd has the CLI, the capability, its arguments, how it is called, and how the world
/// stands before it runs.
struct Case {
    name: String,
    placement: Placement,
    guards: bool,
    cli: bool,
    capability: &'static str,
    arguments: Value,
    path: Path,
    set: Rc<dyn Fn(&World)>,
}

fn case(
    name: &str,
    placement: Placement,
    capability: &'static str,
    arguments: Value,
    path: Path,
    set: impl Fn(&World) + 'static,
) -> Case {
    Case {
        name: name.to_owned(),
        placement,
        guards: false,
        cli: true,
        capability,
        arguments,
        path,
        set: Rc::new(set),
    }
}

fn plain(name: &str, placement: Placement, capability: &'static str, arguments: Value) -> Case {
    case(
        name,
        placement,
        capability,
        arguments,
        Path::Execute,
        |_| {},
    )
}

impl Case {
    fn guards(mut self) -> Self {
        self.guards = true;
        self
    }

    fn no_cli(mut self) -> Self {
        self.cli = false;
        self
    }

    /// The same case through the fallback a caller outside the driver gets.
    fn fallback(&self) -> Case {
        Case {
            name: format!("{}, fallback", self.name),
            placement: self.placement,
            guards: self.guards,
            cli: self.cli,
            capability: self.capability,
            arguments: self.arguments.clone(),
            path: Path::Execute,
            set: self.set.clone(),
        }
    }

    async fn row(&self) -> Value {
        let world = Arc::new(World::default());
        (self.set)(&world);
        let composition = world::composition(self.placement, self.guards, self.cli, &world);
        let case = &self.name;
        match call(
            &composition,
            self.capability,
            self.arguments.clone(),
            self.path,
        )
        .await
        {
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
        }
    }
}

const OBSERVE: &str = "vpn.observe.v1";
const RULES: &str = "vpn.rules.observe.v1";
const RULE: &str = "vpn.rule.change.v1";
const CONNECT: &str = "vpn.connect.v1";
const OFF: &str = "vpn.off.v1";
const ON: &str = "vpn.on.v1";
const SETUP: &str = "vpn.setup.v1";
const UPGRADE: &str = "vpn.gateway.upgrade.v1";
const CHECK: &str = "readiness.check.vpn.v1";

fn reads() -> Vec<Case> {
    use Placement::{Local, Native, Remote};
    vec![
        plain("observe, native", Native, OBSERVE, json!({})),
        plain(
            "observe, native, members it ignores",
            Native,
            OBSERVE,
            json!({"x": 1}),
        ),
        plain(
            "observe, native, a sequence it ignores",
            Native,
            OBSERVE,
            json!([1]),
        ),
        case(
            "observe, native, down",
            Native,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.socket) = Socket::Down;
            },
        ),
        case(
            "observe, native, a state it does not know",
            Native,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.state) = "warp".into();
            },
        ),
        case(
            "observe, native, health that does not read",
            Native,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.health) = Some("not json".into());
            },
        ),
        case(
            "observe, native, guards missing",
            Native,
            OBSERVE,
            json!({}),
            Path::Execute,
            |_| {},
        )
        .guards(),
        case(
            "observe, native, guards holding",
            Native,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                locked(&w.held).insert("resolver-guards".into());
            },
        )
        .guards(),
        plain("observe, remote", Remote, OBSERVE, json!({})),
        case(
            "observe, remote, machine unread",
            Remote,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.machine_error) = Some("gcloud is not signed in".into());
            },
        ),
        plain("observe, remote, no CLI", Remote, OBSERVE, json!({})).no_cli(),
        case(
            "observe, remote, SSH fails",
            Remote,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.ssh) = Ssh::Fails("ssh: connect to host: timed out".into());
            },
        ),
        case(
            "observe, remote, switched off",
            Remote,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.off) = true;
            },
        ),
        case(
            "observe, remote, Tailscale DNS off",
            Remote,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.corp_dns) = Some(false);
            },
        ),
        case(
            "observe, remote, preferences unread",
            Remote,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.corp_dns) = None;
            },
        ),
        case(
            "observe, native, needs a code",
            Native,
            OBSERVE,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.state) = "needs-code".into();
                *locked(&w.attempt) = "req-1".into();
                *locked(&w.problem) = "the token expired".into();
            },
        ),
        plain("rules, native", Native, RULES, json!({})),
        plain(
            "rules, native, members it ignores",
            Native,
            RULES,
            json!({"x": 1}),
        ),
        plain("rules, remote", Remote, RULES, json!({})),
        case(
            "rules, native, down",
            Native,
            RULES,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.socket) = Socket::Down;
            },
        ),
        case(
            "rules, native, 404",
            Native,
            RULES,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.socket) = Socket::Status(404, "not found".into());
            },
        ),
        case(
            "rules, native, rules that do not read",
            Native,
            RULES,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.rules_unreadable) = true;
            },
        ),
        case(
            "rules, remote, SSH fails",
            Remote,
            RULES,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.ssh) = Ssh::Fails("x".repeat(320));
            },
        ),
        plain("check, native", Native, CHECK, json!({"subject": "vpn"})),
        plain(
            "check, native, guards",
            Native,
            CHECK,
            json!({"subject": "vpn"}),
        )
        .guards(),
        case(
            "check, native, every step holds",
            Native,
            CHECK,
            json!({"subject": "vpn"}),
            Path::Execute,
            |w| {
                locked(&w.held).extend(
                    [
                        "profile",
                        "rename",
                        "root-helper",
                        "gateway-agent",
                        "split-dns",
                    ]
                    .map(str::to_owned),
                );
            },
        ),
        case(
            "check, native, needs a code",
            Native,
            CHECK,
            json!({"subject": "vpn"}),
            Path::Execute,
            |w| {
                *locked(&w.state) = "needs-code".into();
            },
        ),
        case(
            "check, native, down",
            Native,
            CHECK,
            json!({"subject": "vpn"}),
            Path::Execute,
            |w| {
                *locked(&w.socket) = Socket::Down;
            },
        ),
        case(
            "check, native, placement changed",
            Native,
            CHECK,
            json!({"subject": "vpn"}),
            Path::Execute,
            |w| {
                *locked(&w.host_placement) = Ok(Placement::Remote);
            },
        ),
        case(
            "check, native, placement unread",
            Native,
            CHECK,
            json!({"subject": "vpn"}),
            Path::Execute,
            |w| {
                *locked(&w.host_placement) = Err("vpn.placement does not read".into());
            },
        ),
        case(
            "check, native, a check that cannot run",
            Native,
            CHECK,
            json!({"subject": "vpn"}),
            Path::Execute,
            |w| {
                *locked(&w.check_error) = Some("the CLI broke".into());
            },
        ),
        plain(
            "check, native, no CLI",
            Native,
            CHECK,
            json!({"subject": "vpn"}),
        )
        .no_cli(),
        plain("check, remote", Remote, CHECK, json!({"subject": "vpn"})),
        case(
            "check, remote, switched off",
            Remote,
            CHECK,
            json!({"subject": "vpn"}),
            Path::Execute,
            |w| {
                *locked(&w.off) = true;
            },
        ),
        plain("check, local", Local, CHECK, json!({"subject": "vpn"})),
        plain(
            "check, another subject",
            Native,
            CHECK,
            json!({"subject": "machines"}),
        ),
        plain("check, no subject", Native, CHECK, json!({})),
        plain(
            "check, a subject of the wrong type",
            Native,
            CHECK,
            json!({"subject": 1}),
        ),
        plain("check, not an object", Native, CHECK, json!("vpn")),
        plain("check, null", Native, CHECK, json!(null)),
        plain(
            "check, members it ignores",
            Native,
            CHECK,
            json!({"subject": "vpn", "x": "planted-check-arguments"}),
        ),
    ]
}

fn rules() -> Vec<Case> {
    use Placement::{Native, Remote};
    let mut cases = Vec::new();
    for (name, arguments) in [
        ("not an object", json!("add example.com")),
        ("a sequence", json!(["add", "example.com"])),
        ("null", json!(null)),
        ("nothing", json!({})),
        ("no name", json!({"action": "add"})),
        ("no action", json!({"name": "example.com"})),
        (
            "an action of the wrong type",
            json!({"action": 5, "name": "example.com"}),
        ),
        (
            "a name of the wrong type",
            json!({"action": "add", "name": 5}),
        ),
        (
            "an action it does not know",
            json!({"action": "drop", "name": "example.com"}),
        ),
        ("both wrong", json!({"action": "drop", "name": 5})),
        (
            "a name in mixed case",
            json!({"action": "add", "name": "Example.com"}),
        ),
        (
            "a name with no dot",
            json!({"action": "add", "name": "localhost"}),
        ),
        (
            "a name with two dots",
            json!({"action": "add", "name": "a..b.com"}),
        ),
        (
            "a name with a leading hyphen",
            json!({"action": "add", "name": "-a.com"}),
        ),
        ("an empty name", json!({"action": "add", "name": ""})),
        (
            "a name with spaces",
            json!({"action": "add", "name": " example.com "}),
        ),
        (
            "a name too long",
            json!({"action": "add", "name": format!("{}.com", "a".repeat(250))}),
        ),
        (
            "an action echoed (on main)",
            json!({"action": "Echo-Rule-Action", "name": "example.com"}),
        ),
        (
            "a name echoed (on main)",
            json!({"action": "add", "name": "Echo-Rule-Name"}),
        ),
        (
            "a member it ignores",
            json!({"action": "add", "name": "example.com", "token": "planted-rule-member"}),
        ),
    ] {
        cases.push(plain(&format!("rule, {name}"), Native, RULE, arguments));
    }
    let add = |name: &str| json!({"action": "add", "name": name});
    cases.extend([
        plain("rule, add, already", Native, RULE, add("corp.example.com")),
        plain("rule, add, made", Native, RULE, add("example.com")),
        case(
            "rule, add, made, no DNS address",
            Native,
            RULE,
            add("example.com"),
            Path::Execute,
            |w| {
                locked(&w.dns_address).clear();
            },
        ),
        plain(
            "rule, remove, made",
            Native,
            RULE,
            json!({"action": "remove", "name": "corp.example.com"}),
        ),
        plain(
            "rule, remove, already",
            Native,
            RULE,
            json!({"action": "remove", "name": "example.com"}),
        ),
        plain(
            "rule, exclude, made",
            Native,
            RULE,
            json!({"action": "exclude", "name": "example.com"}),
        ),
        plain(
            "rule, exclude, already",
            Native,
            RULE,
            json!({"action": "exclude", "name": "www.corp.example.com"}),
        ),
        plain(
            "rule, unexclude, made",
            Native,
            RULE,
            json!({"action": "unexclude", "name": "www.corp.example.com"}),
        ),
        plain(
            "rule, unexclude, already",
            Native,
            RULE,
            json!({"action": "unexclude", "name": "example.com"}),
        ),
        case(
            "rule, refused",
            Native,
            RULE,
            add("example.com"),
            Path::Execute,
            |w| {
                *locked(&w.rule_post) = RulePost::Refuse(500, "the rule store is locked".into());
            },
        ),
        case(
            "rule, answered without the change",
            Native,
            RULE,
            add("example.com"),
            Path::Execute,
            |w| {
                *locked(&w.rule_post) = RulePost::Ignore;
            },
        ),
        case(
            "rule, the rules unread",
            Native,
            RULE,
            add("example.com"),
            Path::Execute,
            |w| {
                *locked(&w.socket) = Socket::Down;
            },
        ),
        case(
            "rule, the rules do not read",
            Native,
            RULE,
            add("example.com"),
            Path::Execute,
            |w| {
                *locked(&w.rules_unreadable) = true;
            },
        ),
        plain("rule, remote, add, made", Remote, RULE, add("example.com")),
        case(
            "rule, remote, refused",
            Remote,
            RULE,
            add("example.com"),
            Path::Execute,
            |w| {
                *locked(&w.rule_post) = RulePost::Refuse(1, "sw-vpnd: the name is reserved".into());
            },
        ),
        case(
            "rule, remote, SSH fails",
            Remote,
            RULE,
            add("example.com"),
            Path::Execute,
            |w| {
                *locked(&w.ssh) = Ssh::Fails("ssh: connect to host: timed out".into());
            },
        ),
    ]);
    cases
}

fn connects() -> Vec<Case> {
    use Placement::{Native, Remote};
    let needs_code = |w: &World| {
        *locked(&w.state) = "needs-code".into();
        *locked(&w.attempt) = "req-1".into();
    };
    let ask = Path::Interact(Reply::None);
    vec![
        plain(
            "connect, native, outside the driver",
            Native,
            CONNECT,
            json!({}),
        ),
        case(
            "connect, native, connected",
            Native,
            CONNECT,
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "connect, native, starts and asks",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "disconnected".into();
                *locked(&w.attempt) = "req-1".into();
            },
        ),
        case(
            "connect, native, starts and asks with no request",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "disconnected".into();
            },
        ),
        case(
            "connect, remote, starts and asks",
            Remote,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "disconnected".into();
                *locked(&w.attempt) = "req-1".into();
            },
        ),
        case(
            "connect, native, needs a code",
            Native,
            CONNECT,
            json!({}),
            ask,
            needs_code,
        ),
        case(
            "connect, native, off",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "off".into();
            },
        ),
        case(
            "connect, native, authentication failed",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "authentication-failed".into();
                *locked(&w.problem) = "the token expired".into();
            },
        ),
        case(
            "connect, native, manual renewal",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "manual-renewal-required".into();
            },
        ),
        case(
            "connect, native, a state it does not know",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "warp".into();
            },
        ),
        case(
            "connect, native, the connect refused",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "disconnected".into();
                *locked(&w.control_error) = "the tunnel is busy".into();
            },
        ),
        case(
            "connect, native, the connect answers a state it does not know",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "disconnected".into();
                *locked(&w.after_connect) = "warp".into();
            },
        ),
        case(
            "connect, native, connecting past its limit",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.state) = "connecting".into();
            },
        ),
        case(
            "connect, native, down",
            Native,
            CONNECT,
            json!({}),
            ask,
            |w| {
                *locked(&w.socket) = Socket::Down;
            },
        ),
        case(
            "connect, native, a code in the arguments",
            Native,
            CONNECT,
            json!({"code": "planted-code-in-arguments"}),
            ask,
            |_| {},
        ),
        case(
            "connect, native, a code accepted",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Code("planted-code-accepted")),
            needs_code,
        ),
        case(
            "connect, remote, a code accepted",
            Remote,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Code("planted-code-accepted")),
            needs_code,
        ),
        case(
            "connect, native, a stale code",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Code("planted-code-stale")),
            |w| {
                *locked(&w.state) = "needs-code".into();
                *locked(&w.attempt) = "req-2".into();
                *locked(&w.code) = CodeAnswer::Stale;
            },
        ),
        case(
            "connect, native, a code refused",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Code("planted-code-refused")),
            |w| {
                *locked(&w.state) = "needs-code".into();
                *locked(&w.code) = CodeAnswer::Refuse("the code was not accepted".into());
            },
        ),
        case(
            "connect, native, a code the gateway echoes (on main)",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Code("echo-code-gateway")),
            |w| {
                *locked(&w.state) = "needs-code".into();
                *locked(&w.code) = CodeAnswer::Refuse("the code {code} is wrong".into());
            },
        ),
        case(
            "connect, native, a code the socket's answer echoes (on main)",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Code("echo-code-native-body")),
            |w| {
                *locked(&w.socket) = Socket::Status(500, "cannot read {body}".into());
            },
        ),
        case(
            "connect, remote, a code SSH's error echoes (on main)",
            Remote,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Code("echo-code-ssh")),
            |w| {
                *locked(&w.ssh) = Ssh::Fails("sw-vpnd: cannot parse {stdin}".into());
            },
        ),
        case(
            "connect, native, answered with no code",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Answered),
            needs_code,
        ),
        case(
            "connect, native, checked while connected",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Checked),
            |_| {},
        ),
        case(
            "connect, native, checked and authentication failed",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Checked),
            |w| {
                *locked(&w.state) = "authentication-failed".into();
                *locked(&w.problem) = "the token expired".into();
            },
        ),
        case(
            "connect, native, answered and disconnected",
            Native,
            CONNECT,
            json!({}),
            Path::Interact(Reply::Answered),
            |w| {
                *locked(&w.state) = "disconnected".into();
            },
        ),
    ]
}

fn switches() -> Vec<Case> {
    use Placement::{Local, Native, Remote};
    vec![
        plain("off, native", Native, OFF, json!({})),
        plain(
            "off, native, members it ignores",
            Native,
            OFF,
            json!({"x": "planted-switch-arguments"}),
        ),
        case("on, native", Native, ON, json!({}), Path::Execute, |w| {
            *locked(&w.state) = "off".into();
            *locked(&w.off) = true;
        }),
        case(
            "on, native, connecting past its settle",
            Native,
            ON,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.state) = "off".into();
                *locked(&w.after_on) = "connecting".into();
            },
        ),
        case(
            "on, native, to connected",
            Native,
            ON,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.state) = "off".into();
                *locked(&w.after_on) = "connected".into();
            },
        ),
        case(
            "off, native, refused",
            Native,
            OFF,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.control_error) = "the tunnel is busy".into();
            },
        ),
        case(
            "off, native, the gateway did not switch",
            Native,
            OFF,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.switches) = false;
            },
        ),
        case(
            "off, native, the record fails",
            Native,
            OFF,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.record_error) = Some("permission denied".into());
            },
        ),
        case(
            "off, native, down",
            Native,
            OFF,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.socket) = Socket::Down;
            },
        ),
        plain("off, remote", Remote, OFF, json!({})),
        case("on, remote", Remote, ON, json!({}), Path::Execute, |w| {
            *locked(&w.off) = true;
            *locked(&w.corp_dns) = Some(false);
        }),
        case(
            "off, remote, tailscale set fails",
            Remote,
            OFF,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.tailscale_set_error) = Some("access denied".into());
            },
        ),
        case(
            "on, remote, the record fails",
            Remote,
            ON,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.off) = true;
                *locked(&w.record_error) = Some("permission denied".into());
            },
        ),
        case(
            "on, remote, preferences unread",
            Remote,
            ON,
            json!({}),
            Path::Execute,
            |w| {
                *locked(&w.off) = true;
                *locked(&w.corp_dns) = None;
            },
        ),
        plain("off, local", Local, OFF, json!({})),
    ]
}

fn setups() -> Vec<Case> {
    use Placement::{Local, Native, Remote};
    let step =
        |slug: &str| -> &'static str { Box::leak(format!("vpn.setup.{slug}.v1").into_boxed_str()) };
    let ask = Path::Interact(Reply::None);
    let held = |slug: &'static str| {
        move |w: &World| {
            locked(&w.held).insert(slug.to_owned());
        }
    };
    vec![
        plain("setup, native", Native, SETUP, json!({})),
        plain(
            "setup, native, members it ignores",
            Native,
            SETUP,
            json!({"x": "planted-setup-arguments"}),
        ),
        plain("setup, remote", Remote, SETUP, json!({})),
        plain("setup, local", Local, SETUP, json!({})),
        case(
            "profile, holds",
            Native,
            step("profile"),
            json!({}),
            ask,
            held("profile"),
        ),
        case(
            "profile, holds",
            Native,
            step("profile"),
            json!({}),
            ask,
            held("profile"),
        )
        .fallback(),
        case(
            "profile, fixed",
            Native,
            step("profile"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "profile, fixed",
            Native,
            step("profile"),
            json!({}),
            ask,
            |_| {},
        )
        .fallback(),
        case(
            "profile, fixed, members it ignores",
            Native,
            step("profile"),
            json!({"x": "planted-setup-arguments"}),
            ask,
            |_| {},
        ),
        case(
            "profile, the fix claims it ran",
            Native,
            step("profile"),
            json!({}),
            ask,
            |w| {
                *locked(&w.fix) = FixAnswer::Claims;
            },
        ),
        case(
            "profile, the fix fails",
            Native,
            step("profile"),
            json!({}),
            ask,
            |w| {
                *locked(&w.fix) = FixAnswer::Errs("the profile could not be copied".into());
            },
        ),
        case(
            "profile, the check cannot run",
            Native,
            step("profile"),
            json!({}),
            ask,
            |w| {
                *locked(&w.check_error) = Some("the CLI broke".into());
            },
        ),
        case(
            "profile, no CLI",
            Native,
            step("profile"),
            json!({}),
            ask,
            |_| {},
        )
        .no_cli(),
        case(
            "rename, asks",
            Native,
            step("rename"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "rename, asks",
            Native,
            step("rename"),
            json!({}),
            ask,
            |_| {},
        )
        .fallback(),
        case(
            "rename, waiting",
            Native,
            step("rename"),
            json!({}),
            Path::Interact(Reply::Checked),
            |_| {},
        ),
        case(
            "rename, answered, still lacking",
            Native,
            step("rename"),
            json!({}),
            Path::Interact(Reply::Answered),
            |_| {},
        ),
        case(
            "rename, answered with a password",
            Native,
            step("rename"),
            json!({}),
            Path::Interact(Reply::Code("planted-admin-password")),
            |_| {},
        ),
        case(
            "rename, answered and holding",
            Native,
            step("rename"),
            json!({}),
            Path::Interact(Reply::Answered),
            held("rename"),
        ),
        case(
            "rename, the root work unread",
            Native,
            step("rename"),
            json!({}),
            ask,
            |w| {
                *locked(&w.root_error) = Some("no such step".into());
            },
        ),
        case(
            "rename, no CLI",
            Native,
            step("rename"),
            json!({}),
            ask,
            |_| {},
        )
        .no_cli(),
        case(
            "root helper, asks",
            Native,
            step("root-helper"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "gateway agent, fixed",
            Native,
            step("gateway-agent"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "gateway, native, holds",
            Native,
            step("gateway"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "gateway, native, holds",
            Native,
            step("gateway"),
            json!({}),
            ask,
            |_| {},
        )
        .fallback(),
        case(
            "gateway, native, down",
            Native,
            step("gateway"),
            json!({}),
            ask,
            |w| {
                *locked(&w.socket) = Socket::Down;
            },
        ),
        case(
            "gateway, native, not on the tailnet",
            Native,
            step("gateway"),
            json!({}),
            ask,
            |w| {
                locked(&w.dns_address).clear();
            },
        ),
        case(
            "placement, holds",
            Native,
            step("placement"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "placement, changed",
            Native,
            step("placement"),
            json!({}),
            ask,
            |w| {
                *locked(&w.host_placement) = Ok(Placement::Remote);
            },
        ),
        case(
            "placement, unread",
            Native,
            step("placement"),
            json!({}),
            ask,
            |w| {
                *locked(&w.host_placement) = Err("vpn.placement does not read".into());
            },
        ),
        case(
            "split DNS, fixed",
            Native,
            step("split-dns"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "resolver guards, asks",
            Native,
            step("resolver-guards"),
            json!({}),
            ask,
            |_| {},
        )
        .guards(),
        case(
            "cloud machine, stops",
            Remote,
            step("cloud-machine"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "cloud machine, stops",
            Remote,
            step("cloud-machine"),
            json!({}),
            ask,
            |_| {},
        )
        .fallback(),
        case(
            "cloud machine, holds",
            Remote,
            step("cloud-machine"),
            json!({}),
            ask,
            held("cloud-machine"),
        ),
        case(
            "gateway, remote, holds",
            Remote,
            step("gateway"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "gateway, remote, SSH fails",
            Remote,
            step("gateway"),
            json!({}),
            ask,
            |w| {
                *locked(&w.ssh) = Ssh::Fails("ssh: connect to host: timed out".into());
            },
        ),
        case(
            "placement, remote, changed",
            Remote,
            step("placement"),
            json!({}),
            ask,
            |_| {},
        ),
        case(
            "split DNS, remote, fixed",
            Remote,
            step("split-dns"),
            json!({}),
            ask,
            |_| {},
        ),
    ]
}

fn upgrades() -> Vec<Case> {
    use Placement::Remote;
    let mut cases = Vec::new();
    for (name, arguments) in [
        ("nothing", json!({})),
        ("null", json!(null)),
        ("not an object", json!("/a/b")),
        ("a binary of the wrong type", json!({"binary": 5})),
        ("a relative binary", json!({"binary": "relative/sw-vpnd"})),
        ("a binary through ..", json!({"binary": "/a/../b"})),
        ("a binary with //", json!({"binary": "/a//b"})),
        ("a binary that is a folder", json!({"binary": "/a/"})),
        ("an empty binary", json!({"binary": ""})),
        (
            "a binary echoed (on main)",
            json!({"binary": "Echo-Binary-Path/sw-vpnd"}),
        ),
    ] {
        cases.push(plain(
            &format!("upgrade, {name}"),
            Remote,
            UPGRADE,
            arguments,
        ));
    }
    let binary = || json!({"binary": "/Users/m/sw-vpnd-linux-amd64"});
    cases.extend([
        plain("upgrade, replaced", Remote, UPGRADE, binary()),
        plain(
            "upgrade, replaced, members it ignores",
            Remote,
            UPGRADE,
            json!({"binary": "/Users/m/sw-vpnd-linux-amd64", "token": "planted-upgrade-member"}),
        ),
        case(
            "upgrade, kept",
            Remote,
            UPGRADE,
            binary(),
            Path::Execute,
            |w| {
                *locked(&w.upgrade) = UpgradeAnswer::Kept;
            },
        ),
        case(
            "upgrade, kept with a reason",
            Remote,
            UPGRADE,
            binary(),
            Path::Execute,
            |w| {
                *locked(&w.upgrade) = UpgradeAnswer::WithReason;
            },
        ),
        case(
            "upgrade, fails",
            Remote,
            UPGRADE,
            binary(),
            Path::Execute,
            |w| {
                *locked(&w.upgrade) = UpgradeAnswer::Errs("scp: connection lost".into());
            },
        ),
        plain("upgrade, no CLI", Remote, UPGRADE, binary()).no_cli(),
    ]);
    cases
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failure_receipt_check_and_request_is_the_table() {
    let mut rows = Vec::new();
    for case in [
        reads(),
        rules(),
        connects(),
        switches(),
        setups(),
        upgrades(),
    ]
    .into_iter()
    .flatten()
    {
        rows.push(case.row().await);
    }
    let mut text = serde_json::to_string_pretty(&Value::Array(rows)).expect("the table");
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
        "the VPN family's failures, receipts, checks or requests differ from \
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
