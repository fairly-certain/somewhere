//! `machine.exec.v1` (Phase P4 of `provisioning-on-verbs.md`): runs a command vector inside a
//! running machine through its instance's [`Executor`](sw_compute::Executor). Never wakes
//! a stopped machine.
//!
//! - Non-interactive (`terminal` absent): runs through `Executor::run` and returns the
//!   command's exit status, captured stdout/stderr and truncation flag in the Operation's
//!   receipt.
//! - Interactive (`terminal` present): allocates a PTY with the requested window size and
//!   bridges live output, stdin and resize frames through [`TerminalSink`] to the transport's
//!   `/v1/terminal/{operation}` channel while the Operation runs.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{
    ExecSession, GuestPath, OperationContext, ProviderError, RunOutput, RunReply, RunRequest,
    Terminal, TerminalSize,
};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{EffectCall, EffectFuture, OperationId};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, NonReplayable, Plain, Ran, Verb};

use crate::RegisterError;
use crate::handlers::{Instances, refused};
use crate::reason;
use crate::verb::{Failure, ran};

/// The capability name.
pub const EXEC: &str = <Exec as sw_verb::Verb>::NAME;

const DEFAULT_BATCH_TIMEOUT: u64 = 300;
const DEFAULT_INTERACTIVE_TIMEOUT: u64 = 8 * 3600;
const MAX_TIMEOUT: u64 = 24 * 3600;
/// Grace added above a command's `timeout_seconds` for the operation's `OperationContext`
/// deadline, giving provider-side timeout handling and guest cleanup room to settle first
/// while preventing a wedged provider or orphaned streaming session from holding a bulkhead
/// permit for 24 hours.
const EXEC_DEADLINE_GRACE: u64 = 30;

/// Composition-root bridge between a live interactive `machine.exec.v1` [`ExecSession`] and
/// the transport's `/v1/terminal/{operation}` endpoint.
pub trait TerminalSink: Send + Sync + std::fmt::Debug {
    /// Registers `session` under `operation`, streams its output to any attached terminal
    /// reader, forwards stdin/resize/eof to its [`ExecControl`], and resolves with its final
    /// [`RunOutput`] once the command exits.
    fn drive<'a>(
        &'a self,
        operation: OperationId,
        session: ExecSession,
    ) -> EffectFuture<'a, Result<RunOutput, ProviderError>>;
}

/// Interactive terminal settings for `machine.exec.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ExecTerminal {
    pub cols: u16,
    pub rows: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub term: Option<String>,
}

/// `machine.exec.v1`'s input arguments.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ExecArguments {
    /// Machine name (`provider/name` or bare name on the host's instance).
    pub machine: String,
    /// Exact argument vector to execute (no host shell expansion).
    pub argv: Vec<String>,
    /// Optional working directory relative to the guest user's home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub dir: Option<String>,
    /// Optional UTF-8 standard input passed to non-interactive commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub stdin: Option<String>,
    /// Optional timeout in seconds (1..=86400; default 300 batch, 28800 interactive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "u64")]
    pub timeout_seconds: Option<u64>,
    /// Optional interactive terminal window; attaches live I/O on `/v1/terminal/{operation}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "ExecTerminal")]
    pub terminal: Option<ExecTerminal>,
    /// Stream stdout/stderr and stdin live on `/v1/terminal/{operation}` without a PTY.
    #[serde(default)]
    pub stream: bool,
    /// Optional explicit provider instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<String>,
}

/// `machine.exec.v1`'s settled output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct ExecResult {
    pub machine: String,
    pub status: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub stdout: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub stderr: String,
    pub truncated: bool,
    pub interactive: bool,
}

pub(crate) struct Exec {
    instances: Arc<Instances>,
    terminals: Option<Arc<dyn TerminalSink>>,
}

impl Verb for Exec {
    const NAME: &'static str = "machine.exec.v1";
    type Input = ExecArguments;
    type Output = ExecResult;
    type Class = NonReplayable;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Run a command vector inside a running machine, optionally attached to a PTY.",
            "Never directly: invoked by sw exec or shell over the daemon terminal stream.",
        )
        .avoid_when("The machine is stopped; start it with machine.start.v1 first because machine.exec.v1 never wakes a machine.")
        .example(json!({
            "machine": "docker/dev",
            "argv": ["uname", "-a"],
        }))
        .arguments(&[
            ("machine", "Its provider/name, as the machines View names it."),
            ("argv", "Exact argument vector to execute in the guest without host shell expansion."),
            ("dir", "Working directory relative to the guest user's home."),
            ("stdin", "UTF-8 standard input passed to non-interactive commands."),
            ("timeout_seconds", "Timeout in seconds (1..=86400; defaults to 300 batch, 28800 interactive)."),
            ("terminal", "Interactive PTY window size (cols, rows, optional term); streams live I/O on /v1/terminal/{operation}."),
            ("stream", "Stream live stdout, stderr, and stdin on /v1/terminal/{operation} without a PTY."),
            ("instance", "The provider instance ID; the host's own when absent."),
        ])
        .cli(CliHint {
            path: Some(vec!["exec".into()]),
            positional: vec!["machine".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: ExecArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ExecResult>, Failure> {
        if input.argv.first().is_none_or(|a| a.trim().is_empty()) {
            return Err(refused(
                reason::SW_MACHINE_NAME_INVALID,
                "argv must contain at least one non-empty command argument".into(),
            )
            .into());
        }
        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let qualified = format!("{}/{}", served.kind, name.name);
        self.instances.check_machine_context_visibility(
            &id,
            &name.name,
            &qualified,
            call.context,
            call.delegation.is_some(),
        )?;
        let executor = served.executor.clone().ok_or_else(|| {
            refused(
                reason::SW_MACHINE_GUEST_UNREACHABLE,
                format!("the {id} instance does not support executing guest commands"),
            )
        })?;
        let interactive = input.terminal.is_some();
        let streaming = interactive || input.stream;
        let default_secs = if interactive {
            DEFAULT_INTERACTIVE_TIMEOUT
        } else {
            DEFAULT_BATCH_TIMEOUT
        };
        let timeout_secs = input
            .timeout_seconds
            .unwrap_or(default_secs)
            .clamp(1, MAX_TIMEOUT);
        let clock = self.instances.clock();
        let request_timeout = SignedDuration::from_secs(i64::try_from(timeout_secs).unwrap_or(300));
        let outer_budget = SignedDuration::from_secs(
            i64::try_from(
                timeout_secs
                    .saturating_add(EXEC_DEADLINE_GRACE)
                    .min(MAX_TIMEOUT),
            )
            .unwrap_or(i64::try_from(MAX_TIMEOUT).unwrap_or(86_400)),
        );
        let deadline = clock.now().checked_add(outer_budget).ok();
        let op = OperationContext::of(&call, deadline);
        let mut request = RunRequest::home(name.name.clone(), input.argv, request_timeout);
        if let Some(dir) = input.dir.as_deref().filter(|d| !d.is_empty()) {
            let path = GuestPath::new(dir)
                .map_err(|e| refused(reason::SW_MACHINE_NAME_INVALID, e.to_string()))?;
            request = request.under_home(path);
        }
        if let Some(stdin) = input.stdin {
            request.stdin = Some(stdin.into_bytes());
        }
        if let Some(terminal) = input.terminal {
            if terminal.cols == 0 || terminal.rows == 0 {
                return Err(refused(
                    reason::SW_MACHINE_NAME_INVALID,
                    "terminal cols and rows must both be at least 1".into(),
                )
                .into());
            }
            if request.stdin.is_none() {
                request = request.with_stream();
            }
            request = request.with_terminal(Terminal {
                size: TerminalSize {
                    cols: terminal.cols,
                    rows: terminal.rows,
                },
                term: terminal.term,
            });
        } else if input.stream {
            request = request.with_stream();
        }

        let qualified = format!("{}/{}", served.kind, name.name);
        let session = match executor.run(&op, request).await {
            Ok(RunReply::Ran(session)) => session,
            Ok(RunReply::NotRunning { state }) => {
                return Err(refused(
                    reason::SW_MACHINE_NOT_RUNNING,
                    format!(
                        "{qualified} is {state}, not running; start it with machine.start.v1 first"
                    ),
                )
                .into());
            }
            Err(ProviderError::Refused(r))
                if r.reason == sw_compute::reason::SW_PROVIDER_TARGET_ABSENT =>
            {
                return Err(refused(reason::SW_MACHINE_NOT_FOUND, r.message).into());
            }
            Err(err) => return Err(err.into()),
        };

        let output = if streaming && let Some(sink) = &self.terminals {
            sink.drive(call.attempt.operation, session).await?
        } else {
            session.output().await?
        };

        let result = ExecResult {
            machine: qualified.clone(),
            status: output.status,
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            truncated: output.truncated,
            interactive,
        };
        let summary = format!("{qualified} exited with status {}.", output.status);
        let native: Value = json!({
            "machine": qualified,
            "status": output.status,
            "truncated": output.truncated,
            "interactive": interactive,
        });
        ran(result, native, summary, None, id.as_str())
    }
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    terminals: Option<Arc<dyn TerminalSink>>,
) -> Result<(), RegisterError> {
    let verb = Exec {
        instances: instances.clone(),
        terminals,
    };
    let host = instances.host.as_str();
    composer.capability(sw_verb::complete(sw_verb::declare(verb, host).options(
        |o| {
            o.bulkhead = Some(crate::bulkheads(instances));
            o.resource = Some(crate::handlers::machine_resource(instances));
            o.bulk = vec!["stdout".into(), "stderr".into()];
            o.publishes = vec!["operation".into()];
            o.interruptible = true;
            o.timeout = SignedDuration::from_secs(i64::try_from(MAX_TIMEOUT).unwrap_or(86_400));
        },
    ))?);
    Ok(())
}
