//! Work VPN operational capabilities (`vpn.control.status.v1`, `vpn.disconnect.v1`,
//! `vpn.gateway.up.v1`, `vpn.gateway.down.v1`, `vpn.gateway.status.v1`,
//! `vpn.gateway.close-bootstrap.v1`, `vpn.install.v1`, `vpn.use.v1`, `vpn.client.guard.v1`).
//!
//! `vpn.control.status.v1` and `vpn.disconnect.v1` speak the gateway control protocol directly
//! in Rust through `sw_family_vpn::Gateway` for the configured placement, falling back to
//! `sw-machined` only for `--bootstrap-iap` or explicit path/target overrides. The GCP
//! infrastructure, placement switch, install, and resolver-guard verbs delegate to
//! `sw-machined` via `ProcessRunner`.

use std::path::PathBuf;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_core::Composer;
use sw_family_vpn::protocol::{Action, Request};
use sw_family_vpn::{Gateway, NativeGateway, Placement, RemoteGateway};
use sw_kernel::describe::CliHint;
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, EffectCall, EffectError, EffectFuture, Execute, Reason,
    Receipt, SchemaDoc,
};

use sw_verb::{Described, IdempotentWrite, RepeatableRead, Variant};

use crate::SwdError;
use crate::bases::machined_bin;
use crate::variant_registration::{VariantRegistration, schema_arguments};

pub const ADAPTER: &str = "vpn-ops";
const GUIDANCE: &str =
    "Never directly: invoked by sw vpn to manage the shared work VPN gateway or client guards.";

sw_verb::variants! {
    ControlStatusVerb = "vpn.control.status.v1", RepeatableRead,
        Described::new("Read structured work VPN control status from the configured gateway.", GUIDANCE);
    DisconnectVerb = "vpn.disconnect.v1", IdempotentWrite,
        Described::new("Pause the work VPN tunnel without shutting down the gateway.", GUIDANCE);
    UpVerb = "vpn.gateway.up.v1", IdempotentWrite,
        Described::new("Reuse, start, or recreate the work VPN gateway with its retained boot disk.", GUIDANCE);
    DownVerb = "vpn.gateway.down.v1", IdempotentWrite,
        Described::new("Cleanly stop and delete the cloud work VPN gateway VM while retaining its disk.", GUIDANCE);
    StatusVerb = "vpn.gateway.status.v1", RepeatableRead,
        Described::new("Inspect work VPN gateway infrastructure, health, and setup checklist.", GUIDANCE);
    CloseBootstrapVerb = "vpn.gateway.close-bootstrap.v1", IdempotentWrite,
        Described::new("Close Somewhere's temporary authenticated IAP bootstrap rule on the cloud gateway.", GUIDANCE);
    InstallVerb = "vpn.install.v1", IdempotentWrite,
        Described::new("Install the private cloud work VPN gateway through temporary authenticated IAP SSH.", GUIDANCE);
    UseVerb = "vpn.use.v1", IdempotentWrite,
        Described::new("Switch the work VPN gateway to another placement, keeping one session.", GUIDANCE);
    ClientGuardVerb = "vpn.client.guard.v1", IdempotentWrite,
        Described::new("Install or remove macOS /etc/resolver guards for work VPN hostname rules.", GUIDANCE);
}

pub const CONTROL_STATUS_CAPABILITY: &str = ControlStatusVerb::NAME;
pub const DISCONNECT_CAPABILITY: &str = DisconnectVerb::NAME;
pub const GATEWAY_UP_CAPABILITY: &str = UpVerb::NAME;
pub const GATEWAY_DOWN_CAPABILITY: &str = DownVerb::NAME;
pub const GATEWAY_STATUS_CAPABILITY: &str = StatusVerb::NAME;
pub const CLOSE_BOOTSTRAP_CAPABILITY: &str = CloseBootstrapVerb::NAME;
pub const INSTALL_CAPABILITY: &str = InstallVerb::NAME;
pub const USE_CAPABILITY: &str = UseVerb::NAME;
pub const CLIENT_GUARD_CAPABILITY: &str = ClientGuardVerb::NAME;

const REASON_FAILED: Reason = Reason::new("SW_VPN_FAILED");
const REASON_INVALID: Reason = sw_kernel::reason::SW_INTENT_ARGUMENTS;

const CONTROL_INPUT: &str = r#"{"type":"object","properties":{"bootstrap_iap":{"type":"boolean","description":"Reach the cloud gateway control socket over GCP IAP SSH"},"record":{"type":"string","description":"Optional path to the cloud gateway deployment record"},"project":{"type":"string","description":"Optional GCP project ID hosting the cloud gateway"},"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"},"native_settings":{"type":"string","description":"Optional path to native work VPN settings"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"additionalProperties":false}"#;
const INFRA_INPUT: &str = r#"{"type":"object","properties":{"structured":{"type":"boolean","description":"Return structured JSON gateway details instead of formatted text"},"record":{"type":"string","description":"Optional path to the cloud gateway deployment record"},"project":{"type":"string","description":"Optional GCP project ID hosting the cloud gateway"},"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"},"native_settings":{"type":"string","description":"Optional path to native work VPN settings"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"additionalProperties":false}"#;
const INSTALL_INPUT: &str = r#"{"type":"object","properties":{"profile_dir":{"type":"string","description":"Directory containing the OpenVPN client profile"},"daemon_binary":{"type":"string","description":"Path to the sw-vpnd binary to install"},"username":{"type":"string","description":"Work VPN username to configure on the gateway"},"routes":{"type":"array","items":{"type":"string"},"description":"CIDR routes to advertise through the work VPN gateway"},"dns_server":{"type":"string","description":"Upstream corporate DNS server IP address"},"dns_domains":{"type":"array","items":{"type":"string"},"description":"DNS suffixes routed to the corporate DNS server"},"proxy_domains":{"type":"array","items":{"type":"string"},"description":"Domains routed through the gateway HTTPS proxy"},"record":{"type":"string","description":"Optional path to the cloud gateway deployment record"},"project":{"type":"string","description":"Optional GCP project ID hosting the cloud gateway"},"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"additionalProperties":false}"#;
const USE_INPUT: &str = r#"{"type":"object","properties":{"placement":{"type":"string","description":"Target work VPN placement (cloud or native)"},"record":{"type":"string","description":"Optional path to the cloud gateway deployment record"},"project":{"type":"string","description":"Optional GCP project ID hosting the cloud gateway"},"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"},"native_settings":{"type":"string","description":"Optional path to native work VPN settings"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"required":["placement"],"additionalProperties":false}"#;
const GUARD_INPUT: &str = r#"{"type":"object","properties":{"suffixes":{"type":"array","items":{"type":"string"},"description":"Domain suffixes to add to or remove from the host resolver guard"},"remove":{"type":"boolean","description":"Remove the host resolver guard instead of installing it"},"target":{"type":"string","description":"Optional Tailscale DNS name of the work VPN gateway"},"native_settings":{"type":"string","description":"Optional path to native work VPN settings"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"additionalProperties":false}"#;

const CONTROL_OUTPUT: &str = r#"{"type":"object","properties":{"state":{"type":"string"}}}"#;
const TEXT_OUTPUT: &str =
    r#"{"type":"object","properties":{"output":{"type":"string"},"gateway":{"type":"object"}}}"#;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlArgs {
    #[serde(default)]
    bootstrap_iap: bool,
    #[serde(default)]
    record: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    native_settings: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct InfraArgs {
    #[serde(default)]
    structured: bool,
    #[serde(default)]
    record: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    native_settings: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallArgs {
    #[serde(default)]
    profile_dir: Option<String>,
    #[serde(default)]
    daemon_binary: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    routes: Vec<String>,
    #[serde(default)]
    dns_server: Option<String>,
    #[serde(default)]
    dns_domains: Vec<String>,
    #[serde(default)]
    proxy_domains: Vec<String>,
    #[serde(default)]
    record: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UseArgs {
    placement: String,
    #[serde(default)]
    record: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    native_settings: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardArgs {
    #[serde(default)]
    suffixes: Vec<String>,
    #[serde(default)]
    remove: bool,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    native_settings: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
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

fn push_opt(argv: &mut Vec<String>, flag: &str, value: &Option<String>) {
    if let Some(v) = value.as_deref().filter(|s| !s.is_empty()) {
        argv.push(flag.to_owned());
        argv.push(v.to_owned());
    }
}

#[derive(Clone, Copy)]
enum Op {
    ControlStatus,
    Disconnect,
    Up,
    Down,
    Status,
    CloseBootstrap,
    Install,
    Use,
    ClientGuard,
}

struct Handler {
    runner: Arc<dyn ProcessRunner>,
    home: PathBuf,
    config_path: PathBuf,
    op: Op,
}

impl Handler {
    fn configured_gateway(&self) -> Result<Gateway, EffectError> {
        let cfg = crate::config::load(&self.config_path)
            .map_err(|e| err_failed(REASON_FAILED, e.to_string()))?;
        let raw = std::env::var("SOMEWHERE_VPN_PLACEMENT")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| cfg.vpn.placement.clone());
        let placement: Placement = raw
            .as_deref()
            .unwrap_or_default()
            .parse()
            .map_err(|e| err_failed(REASON_FAILED, format!("vpn.placement: {e}")))?;
        match placement {
            Placement::Native | Placement::Userspace => Ok(Gateway::Native(NativeGateway {
                socket: crate::vpn::local_socket(&self.home, placement),
                http: Arc::new(crate::http::UnixClient),
            })),
            Placement::Remote => Ok(Gateway::Remote(RemoteGateway {
                target: crate::vpn::remote_target(&cfg),
                runner: self.runner.clone(),
            })),
            Placement::Local => Err(err_failed(
                REASON_FAILED,
                "local VPN placement is not available yet".into(),
            )),
        }
    }

    async fn run_machined(
        &self,
        args: Vec<String>,
        timeout: SignedDuration,
    ) -> Result<String, EffectError> {
        let out = self
            .runner
            .run(ProcessRequest {
                program: machined_bin(),
                args,
                stdin: None,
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

    async fn run_control(&self, action: Action, args: ControlArgs) -> Result<Receipt, EffectError> {
        let direct = !args.bootstrap_iap
            && args.record.is_none()
            && args.project.is_none()
            && args.target.is_none()
            && args.native_settings.is_none()
            && args.config_path.is_none();
        if direct {
            let gw = self.configured_gateway()?;
            let resp = gw
                .control(&Request::new(action))
                .await
                .map_err(|e| err_failed(REASON_FAILED, e.to_string()))?;
            if !resp.error.is_empty() {
                return Err(err_failed(REASON_FAILED, resp.error));
            }
            let val = resp
                .status
                .contract(sw_contract::CONTRACT_VERSION)
                .map_err(|e| err_failed(REASON_FAILED, e.to_string()))?;
            let state = resp.status.state.clone();
            let output = match val {
                Value::Object(map) => map,
                other => Map::from_iter([("status".into(), other)]),
            };
            return Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"state": state}),
                output,
                summary: format!("Work VPN state: {state}."),
                resource_generation: None,
            });
        }
        let mut argv = Vec::new();
        push_opt(&mut argv, "--config", &args.config_path);
        argv.push("vpn".into());
        push_opt(&mut argv, "--record", &args.record);
        push_opt(&mut argv, "--project", &args.project);
        push_opt(&mut argv, "--gateway", &args.target);
        push_opt(&mut argv, "--native-settings", &args.native_settings);
        argv.push(if matches!(action, Action::Disconnect) {
            "disconnect".into()
        } else {
            "control-status".into()
        });
        if args.bootstrap_iap {
            argv.push("--bootstrap-iap".into());
        }
        let raw = self
            .run_machined(argv, SignedDuration::from_mins(2))
            .await?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| err_failed(REASON_FAILED, format!("decoding VPN status: {e}")))?;
        let state = val
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let output = match val {
            Value::Object(map) => map,
            other => Map::from_iter([("status".into(), other)]),
        };
        Ok(Receipt {
            provider: ADAPTER.into(),
            native: json!({"state": state}),
            output,
            summary: format!("Work VPN state: {state}."),
            resource_generation: None,
        })
    }

    async fn run_infra(&self, subcmd: &str, args: InfraArgs) -> Result<Receipt, EffectError> {
        let mut argv = Vec::new();
        push_opt(&mut argv, "--config", &args.config_path);
        if args.structured {
            argv.extend(["-o".into(), "json".into()]);
        }
        argv.push("vpn".into());
        push_opt(&mut argv, "--record", &args.record);
        push_opt(&mut argv, "--project", &args.project);
        push_opt(&mut argv, "--gateway", &args.target);
        push_opt(&mut argv, "--native-settings", &args.native_settings);
        argv.push(subcmd.to_owned());
        let raw = self
            .run_machined(argv, SignedDuration::from_mins(5))
            .await?;
        let mut output = Map::new();
        if args.structured {
            let val: Value = serde_json::from_str(&raw)
                .map_err(|e| err_failed(REASON_FAILED, format!("decoding gateway status: {e}")))?;
            output.insert("gateway".into(), val);
        } else {
            output.insert("output".into(), json!(raw));
        }
        Ok(Receipt {
            provider: ADAPTER.into(),
            native: json!({"operation": subcmd}),
            output,
            summary: format!("VPN gateway {subcmd} completed."),
            resource_generation: None,
        })
    }
}

impl Execute for Handler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            match self.op {
                Op::ControlStatus => {
                    let args: ControlArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    self.run_control(Action::Status, args).await
                }
                Op::Disconnect => {
                    let args: ControlArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    self.run_control(Action::Disconnect, args).await
                }
                Op::Up | Op::Down | Op::Status | Op::CloseBootstrap => {
                    let args: InfraArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let subcmd = match self.op {
                        Op::Up => "up",
                        Op::Down => "down",
                        Op::Status => "status",
                        Op::CloseBootstrap => "close-bootstrap",
                        _ => unreachable!(),
                    };
                    self.run_infra(subcmd, args).await
                }
                Op::Install => {
                    let args: InstallArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let mut argv = Vec::new();
                    push_opt(&mut argv, "--config", &args.config_path);
                    argv.push("vpn".into());
                    push_opt(&mut argv, "--record", &args.record);
                    push_opt(&mut argv, "--project", &args.project);
                    push_opt(&mut argv, "--gateway", &args.target);
                    argv.push("install".into());
                    push_opt(&mut argv, "--profile-dir", &args.profile_dir);
                    push_opt(&mut argv, "--daemon-binary", &args.daemon_binary);
                    push_opt(&mut argv, "--username", &args.username);
                    for r in &args.routes {
                        argv.extend(["--route".into(), r.clone()]);
                    }
                    push_opt(&mut argv, "--dns-server", &args.dns_server);
                    for d in &args.dns_domains {
                        argv.extend(["--dns-domain".into(), d.clone()]);
                    }
                    for d in &args.proxy_domains {
                        argv.extend(["--proxy-domain".into(), d.clone()]);
                    }
                    let raw = self
                        .run_machined(argv, SignedDuration::from_mins(10))
                        .await?;
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"installed": true}),
                        output: Map::from_iter([("output".into(), json!(raw))]),
                        summary: "Installed the work VPN gateway.".into(),
                        resource_generation: None,
                    })
                }
                Op::Use => {
                    let args: UseArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let mut argv = Vec::new();
                    push_opt(&mut argv, "--config", &args.config_path);
                    argv.push("vpn".into());
                    push_opt(&mut argv, "--record", &args.record);
                    push_opt(&mut argv, "--project", &args.project);
                    push_opt(&mut argv, "--gateway", &args.target);
                    push_opt(&mut argv, "--native-settings", &args.native_settings);
                    argv.extend(["use".into(), args.placement.clone()]);
                    let raw = self
                        .run_machined(argv, SignedDuration::from_mins(5))
                        .await?;
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"placement": args.placement}),
                        output: Map::from_iter([("output".into(), json!(raw))]),
                        summary: format!("Switched work VPN placement to {}.", args.placement),
                        resource_generation: None,
                    })
                }
                Op::ClientGuard => {
                    let args: GuardArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| err_failed(REASON_INVALID, format!("invalid args: {e}")))?;
                    let mut argv = Vec::new();
                    push_opt(&mut argv, "--config", &args.config_path);
                    argv.push("vpn".into());
                    push_opt(&mut argv, "--gateway", &args.target);
                    push_opt(&mut argv, "--native-settings", &args.native_settings);
                    argv.extend(["client".into(), "guard".into()]);
                    for s in &args.suffixes {
                        argv.extend(["--suffix".into(), s.clone()]);
                    }
                    if args.remove {
                        argv.push("--remove".into());
                    }
                    let raw = self
                        .run_machined(argv, SignedDuration::from_mins(2))
                        .await?;
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"remove": args.remove}),
                        output: Map::from_iter([("output".into(), json!(raw))]),
                        summary: if args.remove {
                            "Removed macOS VPN resolver guards.".into()
                        } else {
                            "Installed macOS VPN resolver guards.".into()
                        },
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
    path: &'static [&'static str],
    positional: &'static [&'static str],
    timeout_mins: i64,
}

pub fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    home: PathBuf,
    config_path: PathBuf,
) -> Result<(), SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| SwdError::Failed(format!("the vpn ops capabilities: {e}"));
    composer.adapter(ADAPTER);
    let specs = [
        Spec {
            variant: VariantRegistration::of::<ControlStatusVerb>(),
            op: Op::ControlStatus,
            input: CONTROL_INPUT,
            output: CONTROL_OUTPUT,
            path: &["vpn", "control-status"],
            positional: &[],
            timeout_mins: 2,
        },
        Spec {
            variant: VariantRegistration::of::<DisconnectVerb>(),
            op: Op::Disconnect,
            input: CONTROL_INPUT,
            output: CONTROL_OUTPUT,
            path: &["vpn", "disconnect"],
            positional: &[],
            timeout_mins: 2,
        },
        Spec {
            variant: VariantRegistration::of::<UpVerb>(),
            op: Op::Up,
            input: INFRA_INPUT,
            output: TEXT_OUTPUT,
            path: &["vpn", "up"],
            positional: &[],
            timeout_mins: 5,
        },
        Spec {
            variant: VariantRegistration::of::<DownVerb>(),
            op: Op::Down,
            input: INFRA_INPUT,
            output: TEXT_OUTPUT,
            path: &["vpn", "down"],
            positional: &[],
            timeout_mins: 5,
        },
        Spec {
            variant: VariantRegistration::of::<StatusVerb>(),
            op: Op::Status,
            input: INFRA_INPUT,
            output: TEXT_OUTPUT,
            path: &["vpn", "status"],
            positional: &[],
            timeout_mins: 2,
        },
        Spec {
            variant: VariantRegistration::of::<CloseBootstrapVerb>(),
            op: Op::CloseBootstrap,
            input: INFRA_INPUT,
            output: TEXT_OUTPUT,
            path: &["vpn", "close-bootstrap"],
            positional: &[],
            timeout_mins: 2,
        },
        Spec {
            variant: VariantRegistration::of::<InstallVerb>(),
            op: Op::Install,
            input: INSTALL_INPUT,
            output: TEXT_OUTPUT,
            path: &["vpn", "install"],
            positional: &[],
            timeout_mins: 10,
        },
        Spec {
            variant: VariantRegistration::of::<UseVerb>(),
            op: Op::Use,
            input: USE_INPUT,
            output: TEXT_OUTPUT,
            path: &["vpn", "use"],
            positional: &["placement"],
            timeout_mins: 5,
        },
        Spec {
            variant: VariantRegistration::of::<ClientGuardVerb>(),
            op: Op::ClientGuard,
            input: GUARD_INPUT,
            output: TEXT_OUTPUT,
            path: &["vpn", "client", "guard"],
            positional: &[],
            timeout_mins: 2,
        },
    ];
    for spec in specs {
        let handler = Arc::new(Handler {
            runner: runner.clone(),
            home: home.clone(),
            config_path: config_path.clone(),
            op: spec.op,
        });
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(spec.variant.name).map_err(|e| bad(&e))?,
            SchemaDoc::parse(spec.input).map_err(|e| bad(&e))?,
            SchemaDoc::parse(spec.output).map_err(|e| bad(&e))?,
            spec.variant.effect(handler),
            ADAPTER,
        );
        decl.timeout = SignedDuration::from_mins(spec.timeout_mins);
        decl.publishes = vec!["operation".into()];
        decl.describe = spec.variant.describe();
        decl.describe.example = Some(match spec.op {
            Op::Use => json!({"placement": "remote"}),
            _ => json!({}),
        });
        decl.describe.arguments = schema_arguments(&decl.input);
        decl.describe.cli = Some(CliHint {
            path: Some(spec.path.iter().map(|s| (*s).to_owned()).collect()),
            positional: spec.positional.iter().map(|s| (*s).to_owned()).collect(),
            columns: Vec::new(),
        });
        composer.capability(decl);
    }
    Ok(())
}
