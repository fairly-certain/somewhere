//! Boat sandbox tailnet enrolment and management capabilities (`vpn.boat.enrol.v1`,
//! `vpn.boat.key.v1`, `vpn.boat.oauth.v1`, `vpn.boat.prune.v1`, `vpn.boat.remove.v1`,
//! `vpn.boat.status.v1`), backed by `sw-machined vpn boat`.
//!
//! Secrets for `vpn.boat.key.v1` and `vpn.boat.oauth.v1` travel only as one-time
//! interaction answers (`SecretPath::RequestBodyOnce`) and are piped strictly to
//! `sw-machined` on standard input, never in Intent arguments or command-line flags.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, json};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_core::Composer;
use sw_kernel::describe::CliHint;
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, EffectCall, EffectError, EffectFuture, Execute,
    Interacted, InteractionKind, InteractionReply, InteractionRequest, Place, Reason, Receipt,
    SchemaDoc, SecretPath,
};

use sw_verb::{Described, IdempotentWrite, RepeatableRead, Variant};

use crate::SwdError;
use crate::bases::machined_bin;
use crate::variant_registration::VariantRegistration;

pub const ADAPTER: &str = "vpn-boat";
const GUIDANCE: &str =
    "Never directly: invoked by sw vpn boat to manage Boat sandbox tailnet enrolment.";

sw_verb::variants! {
    EnrolVerb = "vpn.boat.enrol.v1", IdempotentWrite,
        Described::new("Enrol a Boat sandbox onto the tailnet with the DNS guard as tag:forge-boat.", GUIDANCE);
    KeyVerb = "vpn.boat.key.v1", IdempotentWrite,
        Described::new("Store a reusable tag:forge-boat Tailscale auth key in the login Keychain.", GUIDANCE);
    OAuthVerb = "vpn.boat.oauth.v1", IdempotentWrite,
        Described::new("Store the Tailscale OAuth client that creates Boat enrolment keys and prunes devices.", GUIDANCE);
    PruneVerb = "vpn.boat.prune.v1", IdempotentWrite,
        Described::new("Delete Boat tailnet devices that are expired or offline with no matching sandbox.", GUIDANCE);
    RemoveVerb = "vpn.boat.remove.v1", IdempotentWrite,
        Described::new("Log a Boat sandbox out of the tailnet and delete its tailnet device.", GUIDANCE);
    StatusVerb = "vpn.boat.status.v1", RepeatableRead,
        Described::new("Show a Boat sandbox's tailnet identity and DNS guard status.", GUIDANCE);
}

pub const ENROL_CAPABILITY: &str = EnrolVerb::NAME;
pub const KEY_CAPABILITY: &str = KeyVerb::NAME;
pub const OAUTH_CAPABILITY: &str = OAuthVerb::NAME;
pub const PRUNE_CAPABILITY: &str = PruneVerb::NAME;
pub const REMOVE_CAPABILITY: &str = RemoveVerb::NAME;
pub const STATUS_CAPABILITY: &str = StatusVerb::NAME;

const REASON_FAILED: Reason = Reason::new("SW_VPN_BOAT_FAILED");
const REASON_INVALID: Reason = sw_kernel::reason::SW_INTENT_ARGUMENTS;

const SANDBOX_INPUT: &str = r#"{"type":"object","properties":{"sandbox":{"type":"string","description":"Boat sandbox name to enrol, inspect, or remove"},"target":{"type":"string","description":"Optional work VPN gateway Tailscale DNS target"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"required":["sandbox"],"additionalProperties":false}"#;
const KEY_INPUT: &str = r#"{"type":"object","properties":{},"additionalProperties":false}"#;
const OAUTH_INPUT: &str = r#"{"type":"object","properties":{"client_id":{"type":"string","description":"Tailscale OAuth client ID for Boat sandbox enrolment"}},"required":["client_id"],"additionalProperties":false}"#;
const PRUNE_INPUT: &str = r#"{"type":"object","properties":{"dry_run":{"type":"boolean","description":"List stale Boat sandbox devices without deleting them"}},"additionalProperties":false}"#;
const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"output":{"type":"string"}}}"#;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxArgs {
    sandbox: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OAuthArgs {
    client_id: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PruneArgs {
    #[serde(default)]
    dry_run: bool,
}

fn err_failed(reason: Reason, message: String) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason,
        message,
        chain: Vec::new(),
        retryable: false,
    }
}

#[derive(Clone, Copy)]
enum Op {
    Enrol,
    Key,
    OAuth,
    Prune,
    Remove,
    Status,
}

struct Handler {
    runner: Arc<dyn ProcessRunner>,
    op: Op,
}

impl Handler {
    async fn run_machined(
        &self,
        args: Vec<String>,
        stdin: Option<Vec<u8>>,
        timeout: SignedDuration,
    ) -> Result<String, EffectError> {
        let out = self
            .runner
            .run(ProcessRequest {
                program: machined_bin(),
                args,
                stdin,
                timeout,
                output_cap: 4 << 20,
            })
            .await
            .map_err(|e| err_failed(REASON_FAILED, format!("sw-machined: {e}")))?;
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if out.status != 0 {
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(err_failed(
                REASON_FAILED,
                if detail.is_empty() {
                    format!("sw-machined exited with status {}", out.status)
                } else {
                    detail
                },
            ));
        }
        Ok(stdout)
    }
}

impl Execute for Handler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            match self.op {
                Op::Key | Op::OAuth => Err(err_failed(
                    REASON_FAILED,
                    "secret-bearing Boat credentials must run through swd's interaction flow"
                        .into(),
                )),
                Op::Enrol | Op::Status | Op::Remove => {
                    let args: SandboxArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let mut argv = Vec::new();
                    if let Some(cfg) = args.config_path.as_deref().filter(|s| !s.is_empty()) {
                        argv.extend(["--config".into(), cfg.to_owned()]);
                    }
                    argv.push("vpn".into());
                    if let Some(t) = args.target.as_deref().filter(|s| !s.is_empty()) {
                        argv.extend(["--gateway".into(), t.to_owned()]);
                    }
                    let sub = match self.op {
                        Op::Enrol => "enrol",
                        Op::Status => "status",
                        Op::Remove => "remove",
                        _ => unreachable!(),
                    };
                    argv.extend(["boat".into(), sub.into(), args.sandbox.clone()]);
                    let timeout = if matches!(self.op, Op::Enrol) {
                        SignedDuration::from_mins(10)
                    } else {
                        SignedDuration::from_mins(2)
                    };
                    let raw = self.run_machined(argv, None, timeout).await?;
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"action": sub, "sandbox": args.sandbox}),
                        output: Map::from_iter([("output".into(), json!(raw))]),
                        summary: format!("Boat {sub} for {} completed.", args.sandbox),
                        resource_generation: None,
                    })
                }
                Op::Prune => {
                    let args: PruneArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let mut argv = vec!["vpn".into(), "boat".into(), "prune".into()];
                    if args.dry_run {
                        argv.push("--dry-run".into());
                    }
                    let raw = self
                        .run_machined(argv, None, SignedDuration::from_mins(2))
                        .await?;
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"dry_run": args.dry_run}),
                        output: Map::from_iter([("output".into(), json!(raw))]),
                        summary: "Pruned stale Boat tailnet devices.".into(),
                        resource_generation: None,
                    })
                }
            }
        })
    }

    fn interact<'a>(
        &'a self,
        call: EffectCall<'a>,
        latest: Option<&'a InteractionReply>,
    ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
        match self.op {
            Op::Key => Box::pin(async move {
                let Some(secret) = latest.and_then(|r| r.code.as_ref()) else {
                    return Ok(Interacted::Ask(InteractionRequest {
                        kind: InteractionKind::CodeEntry,
                        subject: "vpn-boat:key".into(),
                        account: Some("tag:forge-boat".into()),
                        purpose: "Enter the reusable tag:forge-boat Tailscale auth key; it travels once to the Keychain and is never written to Somewhere's log.".into(),
                        place: Place::App,
                        consumer: Some("vpn-boat".into()),
                        secret_path: SecretPath::RequestBodyOnce,
                        request: Some("vpn-boat/key".into()),
                        expiry: SignedDuration::from_mins(5),
                        check: None,
                    }));
                };
                let stdin = format!("{}\n", secret.expose()).into_bytes();
                let raw = self
                    .run_machined(
                        vec!["vpn".into(), "boat".into(), "key".into(), "--stdin".into()],
                        Some(stdin),
                        SignedDuration::from_mins(1),
                    )
                    .await?;
                Ok(Interacted::Done(Receipt {
                    provider: ADAPTER.into(),
                    native: json!({"stored": "key"}),
                    output: Map::from_iter([("output".into(), json!(raw))]),
                    summary: "Stored Boat auth key in the login Keychain.".into(),
                    resource_generation: None,
                }))
            }),
            Op::OAuth => Box::pin(async move {
                let args: OAuthArgs = serde_json::from_value(call.arguments.clone())
                    .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                if args.client_id.trim().is_empty() {
                    return Err(err_failed(REASON_INVALID, "client_id is required".into()));
                }
                let Some(secret) = latest.and_then(|r| r.code.as_ref()) else {
                    return Ok(Interacted::Ask(InteractionRequest {
                        kind: InteractionKind::CodeEntry,
                        subject: "vpn-boat:oauth".into(),
                        account: Some(args.client_id.clone()),
                        purpose: "Enter the Tailscale OAuth client secret for Boat sandboxes; it travels once to the Keychain and is never written to Somewhere's log.".into(),
                        place: Place::App,
                        consumer: Some("vpn-boat".into()),
                        secret_path: SecretPath::RequestBodyOnce,
                        request: Some("vpn-boat/oauth".into()),
                        expiry: SignedDuration::from_mins(5),
                        check: None,
                    }));
                };
                let stdin = format!("{}\n", secret.expose()).into_bytes();
                let raw = self
                    .run_machined(
                        vec![
                            "vpn".into(),
                            "boat".into(),
                            "oauth".into(),
                            "--client-id".into(),
                            args.client_id.clone(),
                            "--stdin".into(),
                        ],
                        Some(stdin),
                        SignedDuration::from_mins(1),
                    )
                    .await?;
                Ok(Interacted::Done(Receipt {
                    provider: ADAPTER.into(),
                    native: json!({"stored": "oauth"}),
                    output: Map::from_iter([("output".into(), json!(raw))]),
                    summary: "Stored Boat Tailscale OAuth client in the login Keychain.".into(),
                    resource_generation: None,
                }))
            }),
            _ => {
                let fut = self.execute(call);
                Box::pin(async move { fut.await.map(Interacted::Done) })
            }
        }
    }
}

struct Spec {
    variant: VariantRegistration,
    op: Op,
    input: &'static str,
    subcmd: &'static str,
    positional: &'static [&'static str],
    timeout_mins: i64,
}

pub fn register(composer: &mut Composer, runner: Arc<dyn ProcessRunner>) -> Result<(), SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| SwdError::Failed(format!("the vpn boat capabilities: {e}"));
    composer.adapter(ADAPTER);
    let specs = [
        Spec {
            variant: VariantRegistration::of::<EnrolVerb>(),
            op: Op::Enrol,
            input: SANDBOX_INPUT,
            subcmd: "enrol",
            positional: &["sandbox"],
            timeout_mins: 10,
        },
        Spec {
            variant: VariantRegistration::of::<KeyVerb>(),
            op: Op::Key,
            input: KEY_INPUT,
            subcmd: "key",
            positional: &[],
            timeout_mins: 5,
        },
        Spec {
            variant: VariantRegistration::of::<OAuthVerb>(),
            op: Op::OAuth,
            input: OAUTH_INPUT,
            subcmd: "oauth",
            positional: &[],
            timeout_mins: 5,
        },
        Spec {
            variant: VariantRegistration::of::<PruneVerb>(),
            op: Op::Prune,
            input: PRUNE_INPUT,
            subcmd: "prune",
            positional: &[],
            timeout_mins: 2,
        },
        Spec {
            variant: VariantRegistration::of::<RemoveVerb>(),
            op: Op::Remove,
            input: SANDBOX_INPUT,
            subcmd: "remove",
            positional: &["sandbox"],
            timeout_mins: 2,
        },
        Spec {
            variant: VariantRegistration::of::<StatusVerb>(),
            op: Op::Status,
            input: SANDBOX_INPUT,
            subcmd: "status",
            positional: &["sandbox"],
            timeout_mins: 2,
        },
    ];
    for spec in specs {
        let handler = Arc::new(Handler {
            runner: runner.clone(),
            op: spec.op,
        });
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(spec.variant.name).map_err(|e| bad(&e))?,
            SchemaDoc::parse(spec.input).map_err(|e| bad(&e))?,
            SchemaDoc::parse(OUTPUT_SCHEMA).map_err(|e| bad(&e))?,
            spec.variant.effect(handler),
            ADAPTER,
        );
        decl.timeout = SignedDuration::from_mins(spec.timeout_mins);
        decl.publishes = vec!["operation".into()];
        decl.describe = spec.variant.describe();
        decl.describe.example = Some(match spec.op {
            Op::Enrol | Op::Status | Op::Remove => json!({"sandbox": "bx_example1"}),
            Op::OAuth => json!({"client_id": "k123456CNTRL"}),
            _ => json!({}),
        });
        decl.describe.arguments = match spec.op {
            Op::Enrol | Op::Remove | Op::Status => BTreeMap::from([
                (
                    "sandbox".into(),
                    "Boat sandbox name to enrol, inspect, or remove.".into(),
                ),
                (
                    "target".into(),
                    "Optional work VPN gateway Tailscale DNS target.".into(),
                ),
                ("config_path".into(), "Optional path to config.toml.".into()),
            ]),
            Op::Key => BTreeMap::new(),
            Op::OAuth => BTreeMap::from([(
                "client_id".into(),
                "Tailscale OAuth client ID for Boat sandbox enrolment.".into(),
            )]),
            Op::Prune => BTreeMap::from([(
                "dry_run".into(),
                "List stale Boat sandbox devices without deleting them.".into(),
            )]),
        };
        decl.describe.cli = Some(CliHint {
            path: Some(vec!["vpn".into(), "boat".into(), spec.subcmd.into()]),
            positional: spec.positional.iter().map(|s| (*s).to_owned()).collect(),
            columns: Vec::new(),
        });
        composer.capability(decl);
    }
    Ok(())
}
