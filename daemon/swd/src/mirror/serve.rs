//! `mirror.serve.v1`: manage the `forge-git-mirror.service` systemd user unit and its
//! read-only `/24` access-hook script so `git daemon` serves mirrors to Firecracker guests
//! without depending on the Go CLI.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_core::Composer;
use sw_kernel::describe::{CliHint, Describe};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Reason, Receipt, SchemaDoc,
};

use crate::SwdError;

/// The capability name.
pub const SERVE_CAPABILITY: &str = "mirror.serve.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): swd's own verb name

const UNIT: &str = crate::host_units::MIRROR_UNIT;
pub(crate) const PORT: u16 = 9418;
const SERVE_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);

const REASON_UNSUPPORTED: Reason = Reason::new("SW_MIRROR_SERVE_UNSUPPORTED");
const REASON_FAILED: Reason = Reason::new("SW_MIRROR_SERVE_FAILED");

const INPUT_SCHEMA: &str = r#"{"type":"object","properties":{"remove":{"type":"boolean"},"address":{"type":"string"}},"additionalProperties":false}"#;
const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"unit":{"type":"string"},"path":{"type":"string"},"listen":{"type":"string"},"network":{"type":"string"},"active":{"type":"string"},"removed":{"type":"boolean"}}}"#;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServeArgs {
    #[serde(default)]
    remove: bool,
    #[serde(default)]
    address: Option<String>,
}

#[derive(Debug, Serialize)]
struct ServeResult {
    unit: String,
    path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    listen: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    network: String,
    active: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    removed: bool,
}

struct MirrorServe {
    runner: Arc<dyn ProcessRunner>,
    home: PathBuf,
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

fn plain_abs(path: &Path) -> Result<String, EffectError> {
    let text = path
        .to_str()
        .ok_or_else(|| err_failed(REASON_FAILED, format!("non-UTF-8 path {}", path.display())))?;
    let bad = " \t\r\n\"'\\%$`;&|<>()*?[]#~=";
    if !path.is_absolute() || text.chars().any(|c| bad.contains(c)) {
        return Err(err_failed(
            REASON_FAILED,
            format!("cannot serve mirrors with the path {text:?}: it must be absolute and plain"),
        ));
    }
    Ok(text.to_owned())
}

fn parse_bridge_v4(address: &str) -> Result<(Ipv4Addr, String, String), EffectError> {
    let ip: Ipv4Addr = address.trim().parse().map_err(|_| {
        err_failed(
            REASON_FAILED,
            "the Somewhere bridge address must be an IPv4 address; set firecracker.host_address"
                .into(),
        )
    })?;
    let [a, b, c, _] = ip.octets();
    let network = format!("{a}.{b}.{c}.0/24");
    let prefix = format!("{a}.{b}.{c}.");
    Ok((ip, network, prefix))
}

impl MirrorServe {
    async fn systemctl(&self, args: &[&str]) -> Result<(i32, String, String), EffectError> {
        let mut full = vec!["--user".to_owned()];
        full.extend(args.iter().map(|s| (*s).to_owned()));
        let out = self
            .runner
            .run(ProcessRequest {
                program: PathBuf::from("systemctl"),
                args: full,
                stdin: None,
                timeout: SignedDuration::from_secs(30),
                output_cap: 1 << 20,
            })
            .await
            .map_err(|e| err_failed(REASON_FAILED, format!("systemctl {}: {e}", args.join(" "))))?;
        Ok((
            out.status,
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }

    async fn find_git(&self) -> Result<PathBuf, EffectError> {
        let out = self
            .runner
            .run(ProcessRequest {
                program: PathBuf::from("sh"),
                args: vec!["-c".into(), "command -v git".into()],
                stdin: None,
                timeout: SignedDuration::from_secs(10),
                output_cap: 4096,
            })
            .await
            .map_err(|e| err_failed(REASON_FAILED, format!("finding git: {e}")))?;
        let path = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if out.status != 0 || path.is_empty() {
            return Err(err_failed(REASON_FAILED, "git is not on PATH".into()));
        }
        Ok(PathBuf::from(path))
    }

    async fn run(&self, args: ServeArgs) -> Result<Receipt, EffectError> {
        use std::os::unix::fs::PermissionsExt as _;
        if cfg!(not(target_os = "linux")) {
            return Err(err_failed(
                REASON_UNSUPPORTED,
                "serving mirrors needs a Linux host with systemd user units and the Somewhere bridge"
                    .into(),
            ));
        }
        let unit_dir = self.home.join(".config").join("systemd").join("user");
        let unit_path = unit_dir.join(UNIT);
        let forge_dir = self.home.join(".local").join("share").join("somewhere");
        let root = forge_dir.join("mirrors");
        let hook_path = forge_dir.join("mirror-admit.sh");

        let mut result = ServeResult {
            unit: UNIT.to_owned(),
            path: unit_path.display().to_string(),
            listen: String::new(),
            network: String::new(),
            active: String::new(),
            removed: false,
        };

        if args.remove {
            let _ = self.systemctl(&["disable", "--now", UNIT]).await;
            for path in [&unit_path, &hook_path] {
                if let Err(e) = std::fs::remove_file(path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(err_failed(
                        REASON_FAILED,
                        format!("remove {}: {e}", path.display()),
                    ));
                }
            }
            let (status, _, stderr) = self.systemctl(&["daemon-reload"]).await?;
            if status != 0 {
                return Err(err_failed(
                    REASON_FAILED,
                    format!("systemctl --user daemon-reload failed: {stderr}"),
                ));
            }
            result.removed = true;
        } else {
            let address = args.address.as_deref().unwrap_or("");
            let (ip, network, prefix) = parse_bridge_v4(address)?;
            let git = self.find_git().await?;
            let git_str = plain_abs(&git)?;
            let root_str = plain_abs(&root)?;
            let hook_str = plain_abs(&hook_path)?;

            std::fs::create_dir_all(&root).map_err(|e| {
                err_failed(REASON_FAILED, format!("create {}: {e}", root.display()))
            })?;
            let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
            std::fs::create_dir_all(&unit_dir).map_err(|e| {
                err_failed(REASON_FAILED, format!("create {}: {e}", unit_dir.display()))
            })?;

            let hook_text = crate::host_units::mirror_admit_hook(&prefix, &network);
            sw_store::durable::replace(&hook_path, hook_text.as_bytes()).map_err(|e| {
                err_failed(REASON_FAILED, format!("write {}: {e}", hook_path.display()))
            })?;
            std::fs::set_permissions(&hook_path, std::fs::Permissions::from_mode(0o700)).map_err(
                |e| err_failed(REASON_FAILED, format!("chmod {}: {e}", hook_path.display())),
            )?;

            let unit_text = crate::host_units::mirror_unit(
                &git_str,
                &root_str,
                &ip.to_string(),
                PORT,
                &hook_str,
            );
            sw_store::durable::replace(&unit_path, unit_text.as_bytes()).map_err(|e| {
                err_failed(REASON_FAILED, format!("write {}: {e}", unit_path.display()))
            })?;

            for step in [
                &["daemon-reload"][..],
                &["enable", UNIT][..],
                &["restart", UNIT][..],
            ] {
                let (status, _, stderr) = self.systemctl(step).await?;
                if status != 0 {
                    return Err(err_failed(
                        REASON_FAILED,
                        format!("systemctl --user {} failed: {stderr}", step.join(" ")),
                    ));
                }
            }
            result.listen = format!("{ip}:{PORT}");
            result.network = network;
        }

        let (_, active, _) = self.systemctl(&["is-active", UNIT]).await.unwrap_or((
            1,
            "inactive".into(),
            String::new(),
        ));
        result.active = if active.is_empty() {
            "inactive".into()
        } else {
            active
        };

        let summary = if result.removed {
            format!("Removed {UNIT}; mirrors stay on disk.")
        } else {
            format!(
                "{UNIT} is {}: git://{}/<GitLab path>.git for {}.",
                result.active, result.listen, result.network
            )
        };
        let value = serde_json::to_value(&result)
            .map_err(|e| err_failed(REASON_FAILED, format!("encode result: {e}")))?;
        let output = match value {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        Ok(Receipt {
            provider: super::ADAPTER.into(),
            native: json!({"unit": UNIT, "active": result.active, "removed": result.removed}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

impl Execute for MirrorServe {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: ServeArgs = serde_json::from_value(call.arguments.clone()).map_err(|e| {
                err_failed(
                    sw_kernel::reason::SW_INTENT_ARGUMENTS,
                    format!("invalid mirror.serve.v1 arguments: {e}"),
                )
            })?;
            self.run(args).await
        })
    }
}

pub(crate) fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    home: PathBuf,
) -> Result<(), SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| SwdError::Failed(format!("the mirror serve capability: {e}"));
    let name = CapabilityName::new(SERVE_CAPABILITY).map_err(|e| bad(&e))?;
    let mut decl = CapabilityDecl::new(
        name,
        SchemaDoc::parse(INPUT_SCHEMA).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT_SCHEMA).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(MirrorServe { runner, home })),
        super::ADAPTER,
    );
    decl.timeout = SERVE_TIMEOUT;
    decl.publishes = vec!["operation".into()];
    decl.describe = Describe {
        summary: "Install, restart, or remove the systemd user unit serving host Git mirrors read-only on the Somewhere bridge.".into(),
        use_when: Some("Never directly: invoked by sw host mirror serve to manage the bridge git-daemon unit.".into()),
        avoid_when: None,
        prerequisites: Vec::new(),
        example: Some(json!({"address": "172.31.240.1"})),
        arguments: BTreeMap::from([
            ("remove".into(), "Stop and remove the systemd user unit; mirrors stay on disk.".into()),
            ("address".into(), "Somewhere bridge IPv4 address (firecracker.host_address).".into()),
        ]),
        cli: Some(CliHint {
            path: Some(vec!["host".into(), "mirror".into(), "serve".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        }),
    };
    composer.capability(decl);
    Ok(())
}
