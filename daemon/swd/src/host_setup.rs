//! Linux host onboarding readiness check and step execution (`host.setup.check.v1`,
//! `host.setup.apply.v1`), backed by `sw-machined host setup`.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_core::Composer;
use sw_kernel::describe::{CliHint, Describe};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Reason, Receipt, SchemaDoc,
};

use crate::SwdError;
use crate::bases::machined_bin;

pub const ADAPTER: &str = "host-setup";
pub const CHECK_CAPABILITY: &str = "host.setup.check.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name
pub const APPLY_CAPABILITY: &str = "host.setup.apply.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name

const REASON_UNSUPPORTED: Reason = Reason::new("SW_HOST_SETUP_UNSUPPORTED");
const REASON_FAILED: Reason = Reason::new("SW_HOST_SETUP_FAILED");

const CHECK_INPUT: &str = r#"{"type":"object","properties":{"backend":{"type":"string","description":"Machine backend to check readiness for"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"additionalProperties":false}"#;
const APPLY_INPUT: &str = r#"{"type":"object","properties":{"step":{"type":"string","description":"Identifier of the host setup step to run"},"backend":{"type":"string","description":"Machine backend to prepare"},"config_path":{"type":"string","description":"Optional path to config.toml"},"refresh_db":{"type":"boolean","description":"Refresh the shared local database snapshot during setup"},"options":{"type":"object","description":"Step-specific key/value options passed to sw-machined"}},"required":["step"],"additionalProperties":false}"#;
const CHECK_OUTPUT: &str =
    r#"{"type":"object","properties":{"backend":{"type":"string"},"steps":{"type":"array"}}}"#;
const APPLY_OUTPUT: &str =
    r#"{"type":"object","properties":{"step":{"type":"string"},"output":{"type":"string"}}}"#;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckArgs {
    #[serde(default)]
    backend: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyArgs {
    step: String,
    #[serde(default)]
    backend: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
    #[serde(default)]
    refresh_db: bool,
    #[serde(default)]
    options: BTreeMap<String, String>,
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

struct SetupCheck {
    runner: Arc<dyn ProcessRunner>,
}

impl Execute for SetupCheck {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: CheckArgs = serde_json::from_value(call.arguments.clone()).map_err(|e| {
                err_failed(
                    sw_kernel::reason::SW_INTENT_ARGUMENTS,
                    format!("invalid host.setup.check.v1 arguments: {e}"),
                )
            })?;
            if cfg!(not(target_os = "linux")) {
                return Err(err_failed(
                    REASON_UNSUPPORTED,
                    format!(
                        "sw host setup prepares a Linux host, and this is {}",
                        std::env::consts::OS
                    ),
                ));
            }
            let mut argv = vec!["-o".to_owned(), "json".to_owned()];
            if let Some(cfg) = args.config_path.filter(|s| !s.is_empty()) {
                argv.extend(["--config".into(), cfg]);
            }
            if let Some(be) = args.backend.filter(|s| !s.is_empty()) {
                argv.extend(["--backend".into(), be]);
            }
            argv.extend(["host".into(), "setup".into()]);
            let out = self
                .runner
                .run(ProcessRequest {
                    program: machined_bin(),
                    args: argv,
                    stdin: None,
                    timeout: SignedDuration::from_mins(1),
                    output_cap: 4 << 20,
                })
                .await
                .map_err(|e| err_failed(REASON_FAILED, format!("sw-machined: {e}")))?;
            if out.status != 0 {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                return Err(err_failed(REASON_FAILED, detail));
            }
            let val: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
                err_failed(
                    REASON_FAILED,
                    format!("decoding host setup check output: {e}"),
                )
            })?;
            let output = match val {
                Value::Object(map) => map,
                other => Map::from_iter([("plan".into(), other)]),
            };
            let steps = output
                .get("steps")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"steps": steps}),
                output,
                summary: format!("Checked {steps} host setup step(s)."),
                resource_generation: None,
            })
        })
    }
}

struct SetupApply {
    runner: Arc<dyn ProcessRunner>,
}

impl Execute for SetupApply {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let args: ApplyArgs = serde_json::from_value(call.arguments.clone()).map_err(|e| {
                err_failed(
                    sw_kernel::reason::SW_INTENT_ARGUMENTS,
                    format!("invalid host.setup.apply.v1 arguments: {e}"),
                )
            })?;
            if cfg!(not(target_os = "linux")) {
                return Err(err_failed(
                    REASON_UNSUPPORTED,
                    format!(
                        "sw host setup prepares a Linux host, and this is {}",
                        std::env::consts::OS
                    ),
                ));
            }
            let mut argv = Vec::new();
            if let Some(cfg) = args.config_path.filter(|s| !s.is_empty()) {
                argv.extend(["--config".into(), cfg]);
            }
            if let Some(be) = args.backend.filter(|s| !s.is_empty()) {
                argv.extend(["--backend".into(), be]);
            }
            argv.extend([
                "host".into(),
                "setup".into(),
                "--apply".into(),
                "--yes".into(),
                "--step".into(),
                args.step.clone(),
            ]);
            if args.refresh_db {
                argv.push("--refresh-db".into());
            }
            for (k, v) in &args.options {
                argv.push(format!("--{k}"));
                argv.push(v.clone());
            }
            let out = self
                .runner
                .run(ProcessRequest {
                    program: machined_bin(),
                    args: argv,
                    stdin: None,
                    timeout: SignedDuration::from_mins(15),
                    output_cap: 4 << 20,
                })
                .await
                .map_err(|e| err_failed(REASON_FAILED, format!("sw-machined: {e}")))?;
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            if out.status != 0 {
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                return Err(err_failed(REASON_FAILED, detail));
            }
            let output = Map::from_iter([
                ("step".into(), json!(args.step)),
                ("output".into(), json!(stdout)),
            ]);
            Ok(Receipt {
                provider: ADAPTER.into(),
                native: json!({"step": args.step}),
                output,
                summary: format!("Completed host setup step {}.", args.step),
                resource_generation: None,
            })
        })
    }
}

pub fn register(composer: &mut Composer, runner: Arc<dyn ProcessRunner>) -> Result<(), SwdError> {
    let bad =
        |e: &dyn std::fmt::Display| SwdError::Failed(format!("the host setup capabilities: {e}"));
    composer.adapter(ADAPTER);

    let mut check_decl = CapabilityDecl::new(
        CapabilityName::new(CHECK_CAPABILITY).map_err(|e| bad(&e))?,
        SchemaDoc::parse(CHECK_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(CHECK_OUTPUT).map_err(|e| bad(&e))?,
        Effect::RepeatableRead(Arc::new(SetupCheck {
            runner: runner.clone(),
        })),
        ADAPTER,
    );
    check_decl.timeout = SignedDuration::from_mins(1);
    check_decl.publishes = vec!["operation".into()];
    check_decl.describe = Describe {
        summary: "Check Linux host readiness across all Firecracker onboarding setup steps.".into(),
        use_when: Some(
            "Never directly: invoked by sw host setup to review host prerequisites.".into(),
        ),
        avoid_when: None,
        prerequisites: Vec::new(),
        example: Some(json!({})),
        arguments: BTreeMap::from([
            (
                "backend".into(),
                "Machine backend to check readiness for.".into(),
            ),
            ("config_path".into(), "Optional path to config.toml.".into()),
        ]),
        cli: Some(CliHint {
            path: Some(vec!["host".into(), "setup".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        }),
    };
    composer.capability(check_decl);

    let mut apply_decl = CapabilityDecl::new(
        CapabilityName::new(APPLY_CAPABILITY).map_err(|e| bad(&e))?,
        SchemaDoc::parse(APPLY_INPUT).map_err(|e| bad(&e))?,
        SchemaDoc::parse(APPLY_OUTPUT).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(SetupApply { runner })),
        ADAPTER,
    );
    apply_decl.timeout = SignedDuration::from_mins(15);
    apply_decl.publishes = vec!["operation".into()];
    apply_decl.describe = Describe {
        summary: "Apply one explicitly approved Linux host setup step.".into(),
        use_when: Some(
            "Never directly: invoked by sw host setup to run one approved onboarding step.".into(),
        ),
        avoid_when: None,
        prerequisites: Vec::new(),
        example: Some(json!({"step": "credentials"})),
        arguments: BTreeMap::from([
            (
                "step".into(),
                "Identifier of the host setup step to run.".into(),
            ),
            ("backend".into(), "Machine backend to prepare.".into()),
            ("config_path".into(), "Optional path to config.toml.".into()),
            (
                "refresh_db".into(),
                "Refresh the QA database snapshot during setup.".into(),
            ),
            (
                "options".into(),
                "Step-specific key/value options passed to sw-machined.".into(),
            ),
        ]),
        cli: None,
    };
    composer.capability(apply_decl);
    Ok(())
}
