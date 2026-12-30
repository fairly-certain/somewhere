//! Host network gateway (`gateway.status.v1`, `gateway.start.v1`, `gateway.stop.v1`):
//! probes direct reachability to optional database, package registry, and Git SSH endpoints,
//! and opens/closes the SSH master tunnel (`-D` SOCKS + optional `-L` database forward) through
//! the gateway host when needed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::{Clock, ProcessRequest, ProcessRunner};
use sw_core::Composer;
use sw_kernel::describe::CliHint;
use sw_kernel::{
    CapabilityDecl, CapabilityName, EffectCall, EffectError, EffectFuture, Execute, Reason,
    Receipt, SchemaDoc,
};
use tokio::net::TcpStream;

use sw_verb::{Described, IdempotentWrite, RepeatableRead, Variant};

use crate::SwdError;
use crate::error::err_failed;
use crate::variant_registration::VariantRegistration;

pub const ADAPTER: &str = "host-gateway";
const GUIDANCE: &str =
    "Never directly: invoked by sw gateway to manage Linux host-to-company network routing.";

sw_verb::variants! {
    StatusVerb = "gateway.status.v1", RepeatableRead,
        Described::new("Probe the direct company-network route and, if needed, the SSH gateway.", GUIDANCE);
    StartVerb = "gateway.start.v1", IdempotentWrite,
        Described::new("Use the direct route when available, otherwise open the SSH gateway through the Mac.", GUIDANCE);
    StopVerb = "gateway.stop.v1", IdempotentWrite,
        Described::new("Close Somewhere's SSH gateway master.", GUIDANCE);
}

pub const STATUS_CAPABILITY: &str = StatusVerb::NAME;
pub const START_CAPABILITY: &str = StartVerb::NAME;
pub const STOP_CAPABILITY: &str = StopVerb::NAME;

const REASON_TARGET_REQUIRED: Reason = Reason::new("SW_GATEWAY_TARGET_REQUIRED");
const REASON_START_FAILED: Reason = Reason::new("SW_GATEWAY_START_FAILED");
const REASON_STOP_FAILED: Reason = Reason::new("SW_GATEWAY_STOP_FAILED");
const REASON_DOWN: Reason = Reason::new("SW_GATEWAY_DOWN");

const INPUT_SCHEMA: &str = r#"{"type":"object","properties":{"mac_ssh_target":{"type":"string","description":"SSH destination for the gateway host tunnel (user@host)"},"bridge_address":{"type":"string","description":"Host bridge IP address guests reach the forwarded services on"},"socks_port":{"type":"integer","description":"Local TCP port for the SOCKS5 forward"},"database_host":{"type":"string","description":"Optional remote PostgreSQL host to probe and forward"},"database_port":{"type":"integer","description":"Optional remote PostgreSQL TCP port to probe and forward"},"registry_probe_url":{"type":"string","description":"Package registry HTTPS URL to probe for direct reachability"},"git_ssh_host":{"type":"string","description":"Git SSH host to probe"},"git_ssh_port":{"type":"integer","description":"Git SSH TCP port to probe"},"backend":{"type":"string","description":"Machine backend name used to scope saved gateway state"}},"additionalProperties":false}"#;
const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"mode":{"type":"string"},"direct":{"type":"object"},"forward":{"type":"object"},"running":{"type":"boolean"},"socks_address":{"type":"string"},"socks_external":{"type":"boolean"},"database_address":{"type":"string"},"socket":{"type":"string"},"target":{"type":"string"},"registry_address":{"type":"string"}}}"#;

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayArgs {
    #[serde(default)]
    mac_ssh_target: String,
    #[serde(default)]
    bridge_address: String,
    #[serde(default)]
    socks_port: u16,
    #[serde(default)]
    database_host: String,
    #[serde(default)]
    database_port: u16,
    #[serde(default)]
    registry_probe_url: String,
    #[serde(default)]
    git_ssh_host: String,
    #[serde(default)]
    git_ssh_port: u16,
    #[serde(default)]
    backend: String,
}

#[derive(Debug, Default, Clone, Serialize)]
struct Probes {
    database: bool,
    registry: bool,
    git: bool,
}

impl Probes {
    fn satisfied(&self, need_database: bool) -> bool {
        (!need_database || self.database) && self.registry && self.git
    }
}

#[derive(Debug, Default, Clone, Serialize)]
struct Status {
    mode: String,
    direct: Probes,
    forward: Probes,
    running: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    socks_address: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    socks_external: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    database_address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    socket: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    target: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    registry_address: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedState {
    mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    socks_url: String,
    saved_at: String,
}

#[derive(Clone)]
struct GatewayService {
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    state_root: PathBuf,
}

fn state_dir_for(state_root: &Path, backend: &str) -> PathBuf {
    if backend == "firecracker" {
        state_root.join(backend)
    } else {
        state_root.to_path_buf()
    }
}

async fn tcp_ok(host: &str, port: u16) -> bool {
    if host.is_empty() || port == 0 {
        return false;
    }
    let addr = format!("{host}:{port}");
    tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .is_ok_and(|res| res.is_ok())
}

async fn http_ok(url: &str) -> bool {
    if url.is_empty() {
        return false;
    }
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    else {
        return false;
    };
    client.head(url).send().await.is_ok()
}

impl GatewayService {
    async fn ssh_check(&self, socket: &Path, target: &str) -> bool {
        if target.is_empty() || !socket.exists() {
            return false;
        }
        self.runner
            .run(ProcessRequest {
                program: PathBuf::from("ssh"),
                args: vec![
                    "-S".into(),
                    socket.display().to_string(),
                    "-O".into(),
                    "check".into(),
                    target.into(),
                ],
                stdin: None,
                timeout: SignedDuration::from_secs(5),
                output_cap: 4096,
            })
            .await
            .is_ok_and(|o| o.status == 0)
    }

    async fn curl_via_socks(&self, url: &str, socks: &str) -> bool {
        if url.is_empty() || socks.is_empty() {
            return false;
        }
        self.runner
            .run(ProcessRequest {
                program: PathBuf::from("curl"),
                args: vec![
                    "-fsS".into(),
                    "-I".into(),
                    "--max-time".into(),
                    "5".into(),
                    "--socks5-hostname".into(),
                    socks.into(),
                    url.into(),
                ],
                stdin: None,
                timeout: SignedDuration::from_secs(6),
                output_cap: 4096,
            })
            .await
            .is_ok_and(|o| o.status == 0)
    }

    async fn nc_via_socks(&self, host: &str, port: u16, socks: &str) -> bool {
        if host.is_empty() || port == 0 || socks.is_empty() {
            return false;
        }
        self.runner
            .run(ProcessRequest {
                program: PathBuf::from("nc"),
                args: vec![
                    "-X".into(),
                    "5".into(),
                    "-x".into(),
                    socks.into(),
                    "-z".into(),
                    "-w".into(),
                    "5".into(),
                    host.into(),
                    port.to_string(),
                ],
                stdin: None,
                timeout: SignedDuration::from_secs(6),
                output_cap: 4096,
            })
            .await
            .is_ok_and(|o| o.status == 0)
    }

    async fn probe_direct(&self, args: &GatewayArgs) -> Probes {
        let (database, registry, git) = tokio::join!(
            tcp_ok(&args.database_host, args.database_port),
            http_ok(&args.registry_probe_url),
            tcp_ok(&args.git_ssh_host, args.git_ssh_port),
        );
        Probes {
            database,
            registry,
            git,
        }
    }

    async fn probe_forward(&self, args: &GatewayArgs, socks_addr: &str) -> Probes {
        let (database, registry, git) = tokio::join!(
            tcp_ok(&args.bridge_address, args.database_port),
            self.curl_via_socks(&args.registry_probe_url, socks_addr),
            self.nc_via_socks(&args.git_ssh_host, args.git_ssh_port, socks_addr),
        );
        Probes {
            database,
            registry,
            git,
        }
    }

    async fn probe_status(&self, args: &GatewayArgs) -> Status {
        let dir = state_dir_for(&self.state_root, &args.backend);
        let socket = dir.join("gateway.sock");
        let socks_port = if args.socks_port == 0 {
            1080
        } else {
            args.socks_port
        };
        let socks_addr = if args.bridge_address.is_empty() {
            String::new()
        } else {
            format!("{}:{socks_port}", args.bridge_address)
        };
        let db_addr = if args.bridge_address.is_empty() || args.database_port == 0 {
            String::new()
        } else {
            format!("{}:{}", args.bridge_address, args.database_port)
        };
        let need_database = !args.database_host.is_empty() && args.database_port > 0;
        let mut status = Status {
            mode: "down".into(),
            direct: Probes::default(),
            forward: Probes::default(),
            running: false,
            socks_address: socks_addr.clone(),
            socks_external: false,
            database_address: db_addr,
            socket: socket.display().to_string(),
            target: args.mac_ssh_target.clone(),
            registry_address: String::new(),
        };
        status.direct = self.probe_direct(args).await;
        if status.direct.satisfied(need_database) {
            status.mode = "direct".into();
            status.socks_address.clear();
            status.database_address.clear();
            return status;
        }
        let running = self.ssh_check(&socket, &args.mac_ssh_target).await;
        let external = !running && tcp_ok(&args.bridge_address, socks_port).await;
        status.running = running;
        status.socks_external = external;
        if running || external {
            status.forward = self.probe_forward(args, &socks_addr).await;
        }
        if status.forward.satisfied(need_database) {
            status.mode = "forward".into();
        }
        status
    }

    fn save_state(&self, args: &GatewayArgs, status: &Status) -> Result<(), EffectError> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = state_dir_for(&self.state_root, &args.backend);
        std::fs::create_dir_all(&dir).map_err(|e| {
            err_failed(
                REASON_START_FAILED,
                format!(
                    "cannot create the gateway state directory {}: {e}",
                    dir.display()
                ),
            )
        })?;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let saved = SavedState {
            mode: status.mode.clone(),
            socks_url: if status.mode == "forward" && !status.socks_address.is_empty() {
                format!("socks5://{}", status.socks_address)
            } else {
                String::new()
            },
            saved_at: self.clock.now().to_string(),
        };
        let bytes = serde_json::to_vec(&saved).map_err(|e| {
            err_failed(
                REASON_START_FAILED,
                format!("cannot encode gateway state: {e}"),
            )
        })?;
        let path = dir.join("gateway.json");
        sw_store::durable::replace(&path, &bytes).map_err(|e| {
            err_failed(
                REASON_START_FAILED,
                format!("cannot persist gateway state {}: {e}", path.display()),
            )
        })?;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    }

    async fn start(&self, args: &GatewayArgs) -> Result<Status, EffectError> {
        use std::os::unix::fs::PermissionsExt as _;
        let status = self.probe_status(args).await;
        if status.mode == "direct" {
            self.save_state(args, &status)?;
            return Ok(status);
        }
        if args.mac_ssh_target.trim().is_empty() {
            return Err(err_failed(
                REASON_TARGET_REQUIRED,
                "no Mac SSH target is configured for the gateway".into(),
            ));
        }
        let dir = state_dir_for(&self.state_root, &args.backend);
        let socket = dir.join("gateway.sock");
        if !status.running {
            std::fs::create_dir_all(&dir).map_err(|e| {
                err_failed(
                    REASON_START_FAILED,
                    format!("cannot create the gateway state directory: {e}"),
                )
            })?;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::remove_file(&socket);
            let mut ssh_args = vec![
                "-M".into(),
                "-S".into(),
                socket.display().to_string(),
                "-fNT".into(),
                "-o".into(),
                "ExitOnForwardFailure=yes".into(),
                "-o".into(),
                "BatchMode=yes".into(),
                "-o".into(),
                "ServerAliveInterval=30".into(),
                "-o".into(),
                "ServerAliveCountMax=3".into(),
            ];
            if !status.socks_external && !status.socks_address.is_empty() {
                ssh_args.push("-D".into());
                ssh_args.push(status.socks_address.clone());
            }
            if !status.database_address.is_empty()
                && !args.database_host.is_empty()
                && args.database_port > 0
            {
                ssh_args.push("-L".into());
                ssh_args.push(format!(
                    "{}:{}:{}",
                    status.database_address, args.database_host, args.database_port
                ));
            }
            ssh_args.push(args.mac_ssh_target.clone());
            let out = self
                .runner
                .run(ProcessRequest {
                    program: PathBuf::from("ssh"),
                    args: ssh_args,
                    stdin: None,
                    timeout: SignedDuration::from_secs(30),
                    output_cap: 1 << 20,
                })
                .await
                .map_err(|e| {
                    err_failed(
                        REASON_DOWN,
                        format!(
                            "cannot open the SSH gateway through {}: {e}",
                            args.mac_ssh_target
                        ),
                    )
                })?;
            if out.status != 0 {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(err_failed(
                    REASON_DOWN,
                    format!(
                        "cannot open the SSH gateway through {}: {}",
                        args.mac_ssh_target,
                        stderr.trim()
                    ),
                ));
            }
        }
        let after = self.probe_status(args).await;
        if after.mode != "forward" {
            return Err(err_failed(
                REASON_DOWN,
                format!(
                    "the gateway is up but the gateway host cannot reach the private network (database={} registry={} git={})",
                    after.forward.database, after.forward.registry, after.forward.git
                ),
            ));
        }
        self.save_state(args, &after)?;
        Ok(after)
    }

    async fn stop(&self, args: &GatewayArgs) -> Result<Status, EffectError> {
        let dir = state_dir_for(&self.state_root, &args.backend);
        let socket = dir.join("gateway.sock");
        if self.ssh_check(&socket, &args.mac_ssh_target).await {
            let out = self
                .runner
                .run(ProcessRequest {
                    program: PathBuf::from("ssh"),
                    args: vec![
                        "-S".into(),
                        socket.display().to_string(),
                        "-O".into(),
                        "exit".into(),
                        args.mac_ssh_target.clone(),
                    ],
                    stdin: None,
                    timeout: SignedDuration::from_secs(15),
                    output_cap: 4096,
                })
                .await
                .map_err(|e| {
                    err_failed(
                        REASON_STOP_FAILED,
                        format!("cannot stop the SSH gateway: {e}"),
                    )
                })?;
            if out.status != 0 {
                return Err(err_failed(
                    REASON_STOP_FAILED,
                    "cannot stop the SSH gateway".into(),
                ));
            }
        }
        let _ = std::fs::remove_file(&socket);
        let _ = std::fs::remove_file(dir.join("gateway.json"));
        Ok(Status {
            mode: "down".into(),
            socket: socket.display().to_string(),
            target: args.mac_ssh_target.clone(),
            ..Status::default()
        })
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Status,
    Start,
    Stop,
}

struct Handler {
    service: GatewayService,
    mode: Mode,
}

impl Execute for Handler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: GatewayArgs =
                serde_json::from_value(call.arguments.clone()).map_err(|e| {
                    err_failed(
                        sw_kernel::reason::SW_INTENT_ARGUMENTS,
                        format!("invalid gateway arguments: {e}"),
                    )
                })?;
            let status = match self.mode {
                Mode::Status => self.service.probe_status(&args).await,
                Mode::Start => self.service.start(&args).await?,
                Mode::Stop => self.service.stop(&args).await?,
            };
            let summary = format!("Gateway mode is {}.", status.mode);
            let value = serde_json::to_value(&status)
                .map_err(|e| err_failed(REASON_START_FAILED, e.to_string()))?;
            let output = match value {
                Value::Object(map) => map,
                _ => Map::new(),
            };
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"mode": status.mode, "running": status.running}),
                output,
                summary,
                resource_generation: None,
            })
        })
    }
}

pub fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    clock: Arc<dyn Clock>,
    state_root: PathBuf,
) -> Result<(), SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| SwdError::Failed(format!("the gateway capabilities: {e}"));
    composer.adapter(ADAPTER);
    let service = GatewayService {
        runner,
        clock,
        state_root,
    };
    let specs = [
        (
            VariantRegistration::of::<StatusVerb>(),
            Mode::Status,
            "status",
        ),
        (VariantRegistration::of::<StartVerb>(), Mode::Start, "start"),
        (VariantRegistration::of::<StopVerb>(), Mode::Stop, "stop"),
    ];
    for (variant, mode, subcmd) in specs {
        let handler = Arc::new(Handler {
            service: service.clone(),
            mode,
        });
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(variant.name).map_err(|e| bad(&e))?,
            SchemaDoc::parse(INPUT_SCHEMA).map_err(|e| bad(&e))?,
            SchemaDoc::parse(OUTPUT_SCHEMA).map_err(|e| bad(&e))?,
            variant.effect(handler),
            ADAPTER,
        );
        decl.timeout = SignedDuration::from_mins(1);
        decl.publishes = vec!["operation".into()];
        decl.describe = variant.describe();
        decl.describe.example = Some(json!({}));
        decl.describe.arguments = BTreeMap::from([
            (
                "mac_ssh_target".into(),
                "SSH destination for the gateway host tunnel (user@host).".into(),
            ),
            (
                "bridge_address".into(),
                "Host bridge IP address guests reach the forwarded services on.".into(),
            ),
            (
                "socks_port".into(),
                "Local TCP port for the SOCKS5 forward.".into(),
            ),
            (
                "database_host".into(),
                "Optional remote PostgreSQL host to probe and forward.".into(),
            ),
            (
                "database_port".into(),
                "Optional remote PostgreSQL TCP port to probe and forward.".into(),
            ),
            (
                "registry_probe_url".into(),
                "Package registry HTTPS URL to probe for direct reachability.".into(),
            ),
            ("git_ssh_host".into(), "Git SSH host to probe.".into()),
            ("git_ssh_port".into(), "Git SSH TCP port to probe.".into()),
            (
                "backend".into(),
                "Machine backend name used to scope saved gateway state.".into(),
            ),
        ]);
        decl.describe.cli = Some(CliHint {
            path: Some(vec!["gateway".into(), subcmd.into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        });
        composer.capability(decl);
    }
    Ok(())
}
