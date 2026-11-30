//! Cloud work VPN tailnet controller web admin capabilities (`vpn.web.pair.v1`,
//! `vpn.web.devices.v1`, `vpn.web.revoke.v1`, `vpn.web.alerts.v1`), running fixed
//! `/usr/local/sbin/sw-vpnd` subcommands over Tailscale SSH via `ProcessRunner`.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_core::Composer;
use sw_kernel::describe::CliHint;
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, EffectCall, EffectError, EffectFuture, Execute, Reason,
    Receipt, SchemaDoc,
};

use sw_verb::{Described, IdempotentWrite, RepeatableRead, Variant};

use crate::SwdError;
use crate::variant_registration::VariantRegistration;

pub const ADAPTER: &str = "vpn-web";
const GUIDANCE: &str = "Never directly: invoked by sw vpn web to manage paired devices or alerts on the VPN controller.";

sw_verb::variants! {
    PairVerb = "vpn.web.pair.v1", IdempotentWrite,
        Described::new("Create a single-use code that pairs one browser with the VPN controller page.", GUIDANCE);
    DevicesVerb = "vpn.web.devices.v1", RepeatableRead,
        Described::new("List paired VPN controller devices.", GUIDANCE);
    RevokeVerb = "vpn.web.revoke.v1", IdempotentWrite,
        Described::new("Revoke one paired VPN controller device.", GUIDANCE);
    AlertsVerb = "vpn.web.alerts.v1", IdempotentWrite,
        Described::new("Enable, disable, or test generic ntfy.sh alerts for the work VPN gateway.", GUIDANCE);
}

pub const PAIR_CAPABILITY: &str = PairVerb::NAME;
pub const DEVICES_CAPABILITY: &str = DevicesVerb::NAME;
pub const REVOKE_CAPABILITY: &str = RevokeVerb::NAME;
pub const ALERTS_CAPABILITY: &str = AlertsVerb::NAME;

const DAEMON_PATH: &str = "/usr/local/sbin/sw-vpnd";
const REASON_FAILED: Reason = Reason::new("SW_VPN_WEB_FAILED");
const REASON_INVALID: Reason = sw_kernel::reason::SW_INTENT_ARGUMENTS;

const PAIR_INPUT: &str = r#"{"type":"object","properties":{"name":{"type":"string","description":"Display name for the device being paired with the VPN web controller"},"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"}},"required":["name"],"additionalProperties":false}"#;
const DEVICES_INPUT: &str = r#"{"type":"object","properties":{"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"}},"additionalProperties":false}"#;
const REVOKE_INPUT: &str = r#"{"type":"object","properties":{"id":{"type":"string","description":"Paired device identifier to revoke"},"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"}},"required":["id"],"additionalProperties":false}"#;
const ALERTS_INPUT: &str = r#"{"type":"object","properties":{"action":{"type":"string","enum":["enable","disable","test"],"description":"Alert configuration action to run on the VPN web controller"},"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"}},"required":["action"],"additionalProperties":false}"#;

const PAIR_OUTPUT: &str = r#"{"type":"object","properties":{"code":{"type":"string"},"expires_in":{"type":"string"},"target":{"type":"string"}}}"#;
const DEVICES_OUTPUT: &str =
    r#"{"type":"object","properties":{"devices":{"type":"array"},"target":{"type":"string"}}}"#;
const REVOKE_OUTPUT: &str =
    r#"{"type":"object","properties":{"revoked":{"type":"string"},"target":{"type":"string"}}}"#;
const ALERTS_OUTPUT: &str = r#"{"type":"object","properties":{"action":{"type":"string"},"ntfy_topic":{"type":"string"},"sent":{"type":"string"},"target":{"type":"string"}}}"#;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairArgs {
    name: String,
    #[serde(default)]
    target: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicesArgs {
    #[serde(default)]
    target: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeArgs {
    id: String,
    #[serde(default)]
    target: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertsArgs {
    action: String,
    #[serde(default)]
    target: Option<String>,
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

fn resolve_target(raw: Option<String>) -> Result<String, EffectError> {
    let target = raw
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("SOMEWHERE_VPN_TARGET")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| sw_family_vpn::REMOTE_TARGET.to_owned());
    let valid = target.ends_with(".ts.net")
        && target
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    if !valid {
        return Err(err_failed(
            REASON_INVALID,
            "the gateway target must be a Tailscale DNS name".into(),
        ));
    }
    Ok(target)
}

#[derive(Clone, Copy)]
enum Op {
    Pair,
    Devices,
    Revoke,
    Alerts,
}

struct Handler {
    runner: Arc<dyn ProcessRunner>,
    op: Op,
}

impl Handler {
    async fn run_vpnd(&self, target: &str, args: &[&str]) -> Result<Vec<u8>, EffectError> {
        let mut argv = vec![
            "ssh".to_owned(),
            format!("root@{target}"),
            DAEMON_PATH.to_owned(),
        ];
        argv.extend(args.iter().map(|s| (*s).to_owned()));
        let out = self
            .runner
            .run(ProcessRequest {
                program: "tailscale".into(),
                args: argv,
                stdin: None,
                timeout: SignedDuration::from_mins(1),
                output_cap: 1 << 20,
            })
            .await
            .map_err(|e| err_failed(REASON_FAILED, format!("tailscale ssh: {e}")))?;
        if out.status != 0 {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let line = stderr.lines().map(str::trim).rfind(|l| !l.is_empty());
            return Err(err_failed(
                REASON_FAILED,
                match line {
                    Some(line) if line.len() < 300 => format!("gateway command failed: {line}"),
                    _ => "gateway command failed through Tailscale SSH; check tailnet connectivity, SSH policy and the gateway service".into(),
                },
            ));
        }
        Ok(out.stdout)
    }
}

impl Execute for Handler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            match self.op {
                Op::Pair => {
                    let args: PairArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let name = args.name.trim();
                    if name.is_empty() {
                        return Err(err_failed(REASON_INVALID, "device name is required".into()));
                    }
                    let target = resolve_target(args.target)?;
                    let data = self.run_vpnd(&target, &["web-pair", name]).await?;
                    let val: Value = serde_json::from_slice(&data).map_err(|_| {
                        err_failed(
                            REASON_FAILED,
                            "gateway returned an invalid pairing response".into(),
                        )
                    })?;
                    let code = val
                        .get("code")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            err_failed(
                                REASON_FAILED,
                                "gateway returned an invalid pairing response".into(),
                            )
                        })?
                        .to_owned();
                    let expires = val
                        .get("expires_in")
                        .and_then(Value::as_str)
                        .unwrap_or("10m")
                        .to_owned();
                    let output = Map::from_iter([
                        ("code".into(), json!(code)),
                        ("expires_in".into(), json!(expires)),
                        ("target".into(), json!(target)),
                    ]);
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"target": target, "name": name}),
                        output,
                        summary: format!(
                            "Created a 10-minute pairing code for {name} on {target}."
                        ),
                        resource_generation: None,
                    })
                }
                Op::Devices => {
                    let args: DevicesArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let target = resolve_target(args.target)?;
                    let data = self.run_vpnd(&target, &["web-devices"]).await?;
                    let val: Value = serde_json::from_slice(&data).map_err(|_| {
                        err_failed(
                            REASON_FAILED,
                            "gateway returned an invalid device list".into(),
                        )
                    })?;
                    let devices = match val {
                        Value::Array(arr) => arr,
                        Value::Null => Vec::new(),
                        _ => {
                            return Err(err_failed(
                                REASON_FAILED,
                                "gateway returned an invalid device list".into(),
                            ));
                        }
                    };
                    let count = devices.len();
                    let output = Map::from_iter([
                        ("devices".into(), Value::Array(devices)),
                        ("target".into(), json!(target)),
                    ]);
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"target": target, "count": count}),
                        output,
                        summary: format!("Listed {count} paired controller device(s)."),
                        resource_generation: None,
                    })
                }
                Op::Revoke => {
                    let args: RevokeArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let id = args.id.trim();
                    if id.is_empty() {
                        return Err(err_failed(REASON_INVALID, "device id is required".into()));
                    }
                    let target = resolve_target(args.target)?;
                    let _ = self.run_vpnd(&target, &["web-revoke", id]).await?;
                    let output = Map::from_iter([
                        ("revoked".into(), json!(id)),
                        ("target".into(), json!(target)),
                    ]);
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"target": target, "revoked": id}),
                        output,
                        summary: format!("Revoked paired controller device {id}."),
                        resource_generation: None,
                    })
                }
                Op::Alerts => {
                    let args: AlertsArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    if !matches!(args.action.as_str(), "enable" | "disable" | "test") {
                        return Err(err_failed(
                            REASON_INVALID,
                            "action must be enable, disable, or test".into(),
                        ));
                    }
                    let target = resolve_target(args.target)?;
                    let data = self
                        .run_vpnd(&target, &["web-alerts", &args.action])
                        .await?;
                    let val: Value = serde_json::from_slice(&data).map_err(|_| {
                        err_failed(
                            REASON_FAILED,
                            "gateway returned an invalid alerts response".into(),
                        )
                    })?;
                    let mut output = match val {
                        Value::Object(map) => map,
                        _ => {
                            return Err(err_failed(
                                REASON_FAILED,
                                "gateway returned an invalid alerts response".into(),
                            ));
                        }
                    };
                    output.insert("action".into(), json!(args.action));
                    output.insert("target".into(), json!(target));
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"target": target, "action": args.action}),
                        output,
                        summary: format!("VPN web alerts: {}.", args.action),
                        resource_generation: None,
                    })
                }
            }
        })
    }
}

struct Spec {
    variant: VariantRegistration,
    op: Op,
    input: &'static str,
    output: &'static str,
    subcmd: &'static str,
    positional: &'static [&'static str],
}

pub fn register(composer: &mut Composer, runner: Arc<dyn ProcessRunner>) -> Result<(), SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| SwdError::Failed(format!("the vpn web capabilities: {e}"));
    composer.adapter(ADAPTER);
    let specs = [
        Spec {
            variant: VariantRegistration::of::<PairVerb>(),
            op: Op::Pair,
            input: PAIR_INPUT,
            output: PAIR_OUTPUT,
            subcmd: "pair",
            positional: &[],
        },
        Spec {
            variant: VariantRegistration::of::<DevicesVerb>(),
            op: Op::Devices,
            input: DEVICES_INPUT,
            output: DEVICES_OUTPUT,
            subcmd: "devices",
            positional: &[],
        },
        Spec {
            variant: VariantRegistration::of::<RevokeVerb>(),
            op: Op::Revoke,
            input: REVOKE_INPUT,
            output: REVOKE_OUTPUT,
            subcmd: "revoke",
            positional: &["id"],
        },
        Spec {
            variant: VariantRegistration::of::<AlertsVerb>(),
            op: Op::Alerts,
            input: ALERTS_INPUT,
            output: ALERTS_OUTPUT,
            subcmd: "alerts",
            positional: &["action"],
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
            SchemaDoc::parse(spec.output).map_err(|e| bad(&e))?,
            spec.variant.effect(handler),
            ADAPTER,
        );
        decl.timeout = SignedDuration::from_mins(1);
        decl.publishes = vec!["operation".into()];
        decl.describe = spec.variant.describe();
        decl.describe.example = Some(match spec.op {
            Op::Pair => json!({"name": "phone"}),
            Op::Devices => json!({}),
            Op::Revoke => json!({"id": "dev-1"}),
            Op::Alerts => json!({"action": "test"}),
        });
        decl.describe.arguments = match spec.op {
            Op::Pair => BTreeMap::from([
                (
                    "name".into(),
                    "Display name for the device being paired with the VPN web controller.".into(),
                ),
                (
                    "target".into(),
                    "Optional Tailscale DNS name of the work VPN gateway.".into(),
                ),
            ]),
            Op::Devices => BTreeMap::from([(
                "target".into(),
                "Optional Tailscale DNS name of the work VPN gateway.".into(),
            )]),
            Op::Revoke => BTreeMap::from([
                ("id".into(), "Paired device identifier to revoke.".into()),
                (
                    "target".into(),
                    "Optional Tailscale DNS name of the work VPN gateway.".into(),
                ),
            ]),
            Op::Alerts => BTreeMap::from([
                (
                    "action".into(),
                    "Alert configuration action to run on the VPN web controller.".into(),
                ),
                (
                    "target".into(),
                    "Optional Tailscale DNS name of the work VPN gateway.".into(),
                ),
            ]),
        };
        decl.describe.cli = Some(CliHint {
            path: Some(vec!["vpn".into(), "web".into(), spec.subcmd.into()]),
            positional: spec.positional.iter().map(|s| (*s).to_owned()).collect(),
            columns: Vec::new(),
        });
        composer.capability(decl);
    }
    Ok(())
}
