//! Firecracker base generation inspection and selection (`machine.base.status.v1`,
//! `machine.base.history.v1`, `machine.base.select.v1`), backed by `sw-machined`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compute::{ProcessRequest, ProcessRunner};
use sw_core::Composer;
use sw_kernel::describe::{CliHint, Describe};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute, Reason,
    Receipt, SchemaDoc,
};

use crate::SwdError;
use crate::error::err_failed;

pub const ADAPTER: &str = "host-bases";
pub const STATUS_CAPABILITY: &str = "machine.base.status.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name
pub const HISTORY_CAPABILITY: &str = "machine.base.history.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name
pub const SELECT_CAPABILITY: &str = "machine.base.select.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): forged's own verb name

const REASON_UNSUPPORTED: Reason = Reason::new("SW_BASE_UNSUPPORTED");
const REASON_FAILED: Reason = Reason::new("SW_BASE_FAILED");

const STATUS_INPUT: &str = r#"{"type":"object","properties":{"check_remotes":{"type":"boolean","description":"Also compare local base inputs against remote Git branches"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"additionalProperties":false}"#;
const HISTORY_INPUT: &str = r#"{"type":"object","properties":{"config_path":{"type":"string","description":"Optional path to config.toml"}},"additionalProperties":false}"#;
const SELECT_INPUT: &str = r#"{"type":"object","properties":{"generation_id":{"type":"string","description":"Sealed base generation identifier to activate"},"config_path":{"type":"string","description":"Optional path to config.toml"}},"required":["generation_id"],"additionalProperties":false}"#;
const SUMMARY_OUTPUT: &str = r#"{"type":"object","properties":{"generation_id":{"type":"string"},"source_kind":{"type":"string"},"state":{"type":"string"}}}"#;
const HISTORY_OUTPUT: &str = r#"{"type":"object","properties":{"history":{"type":"array"}}}"#;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    #[serde(default)]
    check_remotes: bool,
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryArgs {
    #[serde(default)]
    config_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectArgs {
    generation_id: String,
    #[serde(default)]
    config_path: Option<String>,
}

pub(crate) fn machined_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("sw-machined");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("sw-machined")
}

/// Runs `sw-machined` with `args` and answers its trimmed standard output. A run that does
/// not start, or that exits with a status other than zero, fails with `reason` and what the
/// process wrote: its standard error, or its standard output when that is empty.
pub(crate) async fn run_machined(
    runner: &dyn ProcessRunner,
    reason: Reason,
    args: Vec<String>,
    stdin: Option<Vec<u8>>,
    timeout: SignedDuration,
) -> Result<String, EffectError> {
    let out = runner
        .run(ProcessRequest {
            program: machined_bin(),
            args,
            stdin,
            timeout,
            output_cap: 4 << 20,
        })
        .await
        .map_err(|e| err_failed(reason.clone(), format!("sw-machined: {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if out.status != 0 {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(err_failed(
            reason,
            if detail.is_empty() {
                format!("sw-machined exited with status {}", out.status)
            } else {
                detail
            },
        ));
    }
    Ok(stdout)
}

#[derive(Clone, Copy)]
enum Op {
    Status,
    History,
    Select,
}

struct Handler {
    runner: Arc<dyn ProcessRunner>,
    op: Op,
}

impl Handler {
    async fn run_machined(&self, args: Vec<String>) -> Result<Value, EffectError> {
        if cfg!(not(target_os = "linux")) {
            return Err(err_failed(
                REASON_UNSUPPORTED,
                "base freshness and generation rollback require the local Firecracker host".into(),
            ));
        }
        let stdout = run_machined(
            self.runner.as_ref(),
            REASON_FAILED,
            args,
            None,
            SignedDuration::from_mins(2),
        )
        .await?;
        serde_json::from_str(&stdout)
            .map_err(|e| err_failed(REASON_FAILED, format!("decoding sw-machined output: {e}")))
    }
}

impl Execute for Handler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            let mut argv = vec!["-o".to_owned(), "json".to_owned()];
            match self.op {
                Op::Status => {
                    let args: StatusArgs =
                        serde_json::from_value(call.arguments.clone()).map_err(|e| {
                            err_failed(
                                sw_kernel::reason::SW_INTENT_ARGUMENTS,
                                format!("invalid machine.base.status.v1 arguments: {e}"),
                            )
                        })?;
                    if let Some(cfg) = args.config_path.filter(|s| !s.is_empty()) {
                        argv.extend(["--config".into(), cfg]);
                    }
                    argv.extend(["machine".into(), "base".into(), "status".into()]);
                    if args.check_remotes {
                        argv.push("--check-remotes".into());
                    }
                    let val = self.run_machined(argv).await?;
                    let output = match val {
                        Value::Object(map) => map,
                        other => Map::from_iter([("summary".into(), other)]),
                    };
                    let generation = output
                        .get("generation_id")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    let state = output
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"generation_id": generation, "state": state}),
                        output,
                        summary: format!("Base {generation}: {state}."),
                        resource_generation: None,
                    })
                }
                Op::History => {
                    let args: HistoryArgs = serde_json::from_value(call.arguments.clone())
                        .map_err(|e| {
                            err_failed(
                                sw_kernel::reason::SW_INTENT_ARGUMENTS,
                                format!("invalid machine.base.history.v1 arguments: {e}"),
                            )
                        })?;
                    if let Some(cfg) = args.config_path.filter(|s| !s.is_empty()) {
                        argv.extend(["--config".into(), cfg]);
                    }
                    argv.extend(["machine".into(), "base".into(), "history".into()]);
                    let val = self.run_machined(argv).await?;
                    let items = match val {
                        Value::Array(arr) => arr,
                        Value::Null => Vec::new(),
                        other => vec![other],
                    };
                    let count = items.len();
                    let output = Map::from_iter([("history".into(), Value::Array(items))]);
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"count": count}),
                        output,
                        summary: format!("Listed {count} admitted base generation(s)."),
                        resource_generation: None,
                    })
                }
                Op::Select => {
                    let args: SelectArgs =
                        serde_json::from_value(call.arguments.clone()).map_err(|e| {
                            err_failed(
                                sw_kernel::reason::SW_INTENT_ARGUMENTS,
                                format!("invalid machine.base.select.v1 arguments: {e}"),
                            )
                        })?;
                    if args.generation_id.trim().is_empty() {
                        return Err(err_failed(
                            sw_kernel::reason::SW_INTENT_ARGUMENTS,
                            "generation_id is required".into(),
                        ));
                    }
                    if let Some(cfg) = args.config_path.filter(|s| !s.is_empty()) {
                        argv.extend(["--config".into(), cfg]);
                    }
                    argv.extend([
                        "machine".into(),
                        "base".into(),
                        "rollback".into(),
                        args.generation_id.clone(),
                    ]);
                    let val = self.run_machined(argv).await?;
                    let output = match val {
                        Value::Object(map) => map,
                        other => Map::from_iter([("summary".into(), other)]),
                    };
                    let generation = output
                        .get("generation_id")
                        .and_then(Value::as_str)
                        .unwrap_or(&args.generation_id)
                        .to_owned();
                    Ok(Receipt {
                        provider: ADAPTER.into(),
                        native: json!({"generation_id": generation}),
                        output,
                        summary: format!("Selected imported base {generation} for future clones."),
                        resource_generation: None,
                    })
                }
            }
        })
    }
}

pub fn register(composer: &mut Composer, runner: Arc<dyn ProcessRunner>) -> Result<(), SwdError> {
    let bad = |e: &dyn std::fmt::Display| SwdError::Failed(format!("the base capabilities: {e}"));
    composer.adapter(ADAPTER);
    let specs: [(&str, Op, &str, &str, &str, &str); 3] = [
        (
            STATUS_CAPABILITY,
            Op::Status,
            STATUS_INPUT,
            SUMMARY_OUTPUT,
            "Read cached Firecracker base evidence and generation liveness without starting a guest.",
            "status",
        ),
        (
            HISTORY_CAPABILITY,
            Op::History,
            HISTORY_INPUT,
            HISTORY_OUTPUT,
            "List admitted imported Firecracker base generations and retained refresh evidence.",
            "history",
        ),
        (
            SELECT_CAPABILITY,
            Op::Select,
            SELECT_INPUT,
            SUMMARY_OUTPUT,
            "Select an admitted imported Firecracker base generation for future ticket clones.",
            "rollback",
        ),
    ];
    for (cap, op, input_schema, output_schema, summary, subcmd) in specs {
        let handler = Arc::new(Handler {
            runner: runner.clone(),
            op,
        });
        let effect = match op {
            Op::Status | Op::History => Effect::RepeatableRead(handler),
            Op::Select => Effect::IdempotentWrite(handler),
        };
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(cap).map_err(|e| bad(&e))?,
            SchemaDoc::parse(input_schema).map_err(|e| bad(&e))?,
            SchemaDoc::parse(output_schema).map_err(|e| bad(&e))?,
            effect,
            ADAPTER,
        );
        decl.timeout = SignedDuration::from_mins(2);
        decl.publishes = vec!["operation".into()];
        decl.describe = Describe {
            summary: summary.into(),
            use_when: Some(
                "Never directly: invoked by sw machine base to inspect or roll back Firecracker base generations.".into(),
            ),
            avoid_when: None,
            prerequisites: Vec::new(),
            example: Some(if matches!(op, Op::Select) {
                json!({"generation_id": "gen-1"})
            } else {
                json!({})
            }),
            arguments: match op {
                Op::Status => BTreeMap::from([
                    (
                        "check_remotes".into(),
                        "Also compare local base inputs against remote Git branches.".into(),
                    ),
                    ("config_path".into(), "Optional path to config.toml.".into()),
                ]),
                Op::History => {
                    BTreeMap::from([("config_path".into(), "Optional path to config.toml.".into())])
                }
                Op::Select => BTreeMap::from([
                    (
                        "generation_id".into(),
                        "Sealed base generation identifier to activate.".into(),
                    ),
                    ("config_path".into(), "Optional path to config.toml.".into()),
                ]),
            },
            cli: Some(CliHint {
                path: Some(vec!["machine".into(), "base".into(), subcmd.into()]),
                positional: if matches!(op, Op::Select) {
                    vec!["generation_id".into()]
                } else {
                    Vec::new()
                },
                columns: Vec::new(),
            }),
        };
        composer.capability(decl);
    }
    Ok(())
}
