//! `artifacts.serve.v1`: manage the `forge-artifact-cache.service` systemd user unit
//! invoking `swd --serve-artifacts`.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_core::Composer;
use sw_kernel::describe::{CliHint, Describe};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute, Reason,
    Receipt, SchemaDoc,
};

use crate::SwdError;

use super::{ADAPTER, PORT, SERVE_CAPABILITY, UNIT, err_failed, to_output_map};

const REASON_SERVE_UNSUPPORTED: Reason = Reason::new("SW_ARTIFACT_SERVE_UNSUPPORTED");
const REASON_SERVE_FAILED: Reason = Reason::new("SW_ARTIFACT_SERVE_FAILED");

const SERVE_INPUT: &str = r#"{"type":"object","properties":{"remove":{"type":"boolean"},"address":{"type":"string"}},"additionalProperties":false}"#;
const SERVE_OUTPUT: &str = r#"{"type":"object","properties":{"unit":{"type":"string"},"path":{"type":"string"},"listen":{"type":"string"},"network":{"type":"string"},"active":{"type":"string"},"removed":{"type":"boolean"}}}"#;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServeArgs {
    #[serde(default)]
    remove: bool,
    #[serde(default)]
    address: Option<String>,
}

#[derive(Debug, Serialize)]
struct ServeDoc {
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

struct ArtifactsServe {
    runner: Arc<dyn ProcessRunner>,
    home: PathBuf,
    root: PathBuf,
}

fn plain_abs(path: &Path) -> Result<String, EffectError> {
    let text = path.to_str().ok_or_else(|| {
        err_failed(
            REASON_SERVE_FAILED,
            format!("non-UTF-8 path {}", path.display()),
        )
    })?;
    let bad = " \t\r\n\"'\\%$`;&|<>()*?[]#~=";
    if !path.is_absolute() || text.chars().any(|c| bad.contains(c)) {
        return Err(err_failed(
            REASON_SERVE_FAILED,
            format!("cannot serve artefacts with the path {text:?}: it must be absolute and plain"),
        ));
    }
    Ok(text.to_owned())
}

impl ArtifactsServe {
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
            .map_err(|e| {
                err_failed(
                    REASON_SERVE_FAILED,
                    format!("systemctl {}: {e}", args.join(" ")),
                )
            })?;
        Ok((
            out.status,
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }
}

impl Execute for ArtifactsServe {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            use std::os::unix::fs::PermissionsExt as _;
            let args: ServeArgs = serde_json::from_value(call.arguments.clone()).map_err(|e| {
                err_failed(
                    sw_kernel::reason::SW_INTENT_ARGUMENTS,
                    format!("invalid artifacts.serve.v1 arguments: {e}"),
                )
            })?;
            if cfg!(not(target_os = "linux")) {
                return Err(err_failed(
                    REASON_SERVE_UNSUPPORTED,
                    "serving artefacts needs a Linux host with systemd user units and the Somewhere bridge"
                        .into(),
                ));
            }
            let unit_dir = self.home.join(".config").join("systemd").join("user");
            let unit_path = unit_dir.join(UNIT);
            let mut doc = ServeDoc {
                unit: UNIT.to_owned(),
                path: unit_path.display().to_string(),
                listen: String::new(),
                network: String::new(),
                active: String::new(),
                removed: false,
            };
            if args.remove {
                let _ = self.systemctl(&["disable", "--now", UNIT]).await;
                if let Err(e) = std::fs::remove_file(&unit_path)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(err_failed(
                        REASON_SERVE_FAILED,
                        format!("remove {}: {e}", unit_path.display()),
                    ));
                }
                let (status, _, stderr) = self.systemctl(&["daemon-reload"]).await?;
                if status != 0 {
                    return Err(err_failed(
                        REASON_SERVE_FAILED,
                        format!("systemctl --user daemon-reload failed: {stderr}"),
                    ));
                }
                doc.removed = true;
            } else {
                let ip: Ipv4Addr = args.address.as_deref().unwrap_or("").trim().parse().map_err(|_| {
                    err_failed(
                        REASON_SERVE_FAILED,
                        "the Somewhere bridge address must be an IPv4 address; set firecracker.host_address"
                            .into(),
                    )
                })?;
                let (network, _) = crate::host_units::bridge_network(ip);
                // The build symlink, not this build's own path, so the unit runs each new
                // build after an upgrade.
                let exe = crate::host_units::forged_program(&self.home);
                let exe_str = plain_abs(&exe)?;
                let root_str = plain_abs(&self.root)?;
                std::fs::create_dir_all(&self.root).map_err(|e| {
                    err_failed(
                        REASON_SERVE_FAILED,
                        format!("create {}: {e}", self.root.display()),
                    )
                })?;
                let _ =
                    std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(0o700));
                std::fs::create_dir_all(&unit_dir).map_err(|e| {
                    err_failed(
                        REASON_SERVE_FAILED,
                        format!("create {}: {e}", unit_dir.display()),
                    )
                })?;
                let unit_text = crate::host_units::artifact_unit(&exe_str, ip, PORT, &root_str);
                sw_store::durable::replace(&unit_path, unit_text.as_bytes()).map_err(|e| {
                    err_failed(
                        REASON_SERVE_FAILED,
                        format!("write {}: {e}", unit_path.display()),
                    )
                })?;
                for step in [
                    &["daemon-reload"][..],
                    &["enable", UNIT][..],
                    &["restart", UNIT][..],
                ] {
                    let (status, _, stderr) = self.systemctl(step).await?;
                    if status != 0 {
                        return Err(err_failed(
                            REASON_SERVE_FAILED,
                            format!("systemctl --user {} failed: {stderr}", step.join(" ")),
                        ));
                    }
                }
                doc.listen = format!("{ip}:{PORT}");
                doc.network = network;
            }
            let (_, active, _) = self.systemctl(&["is-active", UNIT]).await.unwrap_or((
                1,
                "inactive".into(),
                String::new(),
            ));
            doc.active = if active.is_empty() {
                "inactive".into()
            } else {
                active
            };
            let summary = if doc.removed {
                format!("Removed {UNIT}; the store stays on disk.")
            } else {
                format!(
                    "{UNIT} is {}: http://{}/sha256/<digest> for {}.",
                    doc.active, doc.listen, doc.network
                )
            };
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"unit": UNIT, "active": doc.active, "removed": doc.removed}),
                output: to_output_map(&doc, REASON_SERVE_FAILED)?,
                summary,
                resource_generation: None,
            })
        })
    }
}

pub(crate) fn register(
    composer: &mut Composer,
    runner: Arc<dyn ProcessRunner>,
    home: PathBuf,
    root: PathBuf,
) -> Result<(), SwdError> {
    let bad = |e: &dyn std::fmt::Display| {
        SwdError::Failed(format!("the artifacts serve capability: {e}"))
    };
    let mut serve_decl = CapabilityDecl::new(
        CapabilityName::new(SERVE_CAPABILITY).map_err(|e| bad(&e))?,
        SchemaDoc::parse(SERVE_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(SERVE_OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(ArtifactsServe { runner, home, root })),
        ADAPTER,
    );
    serve_decl.timeout = SignedDuration::from_mins(2);
    serve_decl.publishes = vec!["operation".into()];
    serve_decl.describe = Describe {
        summary: "Install, restart, or remove the systemd user unit serving host artifacts read-only on the Somewhere bridge.".into(),
        use_when: Some("Never directly: invoked by sw host artifacts serve to manage the bridge artifact unit.".into()),
        avoid_when: None,
        prerequisites: Vec::new(),
        example: Some(json!({"address": "172.31.240.1"})),
        arguments: BTreeMap::from([
            ("remove".into(), "Stop and remove the systemd user unit; the store stays on disk.".into()),
            ("address".into(), "Somewhere bridge IPv4 address (firecracker.host_address).".into()),
        ]),
        cli: Some(CliHint {
            path: Some(vec!["host".into(), "artifacts".into(), "serve".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        }),
    };
    composer.capability(serve_decl);
    Ok(())
}
