//! How a guest read went (rust-r2.md, commit 16): every facts read, build plan and build
//! records read asks a running machine one question through its instance's
//! [`Executor`](sw_compute::Executor), which never starts a machine, and the answer is one
//! of six outcomes, each with its coverage and its next action. Go told them apart with a
//! status string, a detail and the order of a `switch`; here a read is [`Reached`], and
//! [`ask`] is the one place that decides which.
//!
//! The family knows the guest's layout: a repository of the stack checkout is
//! `~/stack/<repository>` ([`in_stack`]). A kind is told only a directory under the home.
//!
//! - The machine is at rest: nothing ran and nothing was started. The read is checked and
//!   says so, with the start as the next action.
//! - The command answered, or answered with a failure of its own.
//! - The command did not answer: the guest is asked for the command's help, which only runs
//!   then. A help that answers without the flag the read needs is a companion that predates
//!   it, unsupported, with the sync command; a machine at rest by then stopped during the
//!   read; anything else is the guest path failing, unavailable.

use std::sync::Arc;

use jiff::SignedDuration;
use sw_compute::{
    Executor, GuestPath, InvalidGuestPath, MachineState, OperationContext, ProviderError,
    RunOutput, RunReply, RunRequest,
};
use sw_kernel_types::CoverageStatus;

/// How long one guest question may take, a hypothesis: a full facts read with every JDK
/// probed takes a few seconds on a warm guest.
pub const READ_TIMEOUT: SignedDuration = SignedDuration::from_secs(90);

/// The guest user's stack checkout, under the home: the managed guest layout, which no kind knows.
const STACK: &str = "stack";

/// `request` in `workspace_dir`'s checkout of `repository`, `~/<workspace_dir>/<repository>`.
/// When `workspace_dir` is empty or `"."`, runs in `~/<repository>`.
pub fn in_workspace(
    request: RunRequest,
    workspace_dir: &str,
    repository: &str,
) -> Result<RunRequest, InvalidGuestPath> {
    let repo = GuestPath::new(repository)?;
    let trimmed = workspace_dir.trim();
    let trimmed = trimmed.strip_prefix("~/").unwrap_or(trimmed);
    let dir = if trimmed.is_empty() || trimmed == "." {
        repo
    } else {
        GuestPath::new(trimmed)?.join(&repo)?
    };
    Ok(request.under_home(dir))
}

/// `request` in the stack's checkout of `repository`, `~/stack/<repository>`.
pub fn in_stack(
    request: RunRequest,
    repository: &GuestPath,
) -> Result<RunRequest, InvalidGuestPath> {
    in_workspace(request, STACK, repository.as_str())
}

/// How a command answered, with its output read whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The command ran. A non-zero exit is an answer.
    Ran(RunOutput),
    /// The machine is not running, in this state: nothing ran and nothing was started.
    NotRunning(MachineState),
}

/// A machine's guest as one effect reaches it: its instance's executor, and the effect's
/// attempt, which every command it runs carries.
#[derive(Clone)]
pub struct Reach {
    executor: Arc<dyn Executor>,
    op: OperationContext,
}

impl std::fmt::Debug for Reach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reach")
            .field("attempt", &self.op.attempt)
            .finish_non_exhaustive()
    }
}

impl Reach {
    pub fn new(executor: Arc<dyn Executor>, op: OperationContext) -> Self {
        Self { executor, op }
    }

    /// Runs `request` and reads its whole output.
    pub async fn run(&self, request: RunRequest) -> Result<Reply, ProviderError> {
        Ok(match self.executor.run(&self.op, request).await? {
            RunReply::Ran(session) => Reply::Ran(session.output().await?),
            RunReply::NotRunning { state } => Reply::NotRunning(state),
        })
    }
}

/// The most of a failure's message a read keeps.
const DETAIL: usize = 400;

/// How one guest read went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reached {
    /// The command ran and exited zero.
    Answered(RunOutput),
    /// The command exists in the guest's companion and exited non-zero.
    Failed(RunOutput),
    /// The machine was at rest in this state: nothing ran and nothing was started.
    AtRest(String),
    /// The machine stopped while it was read; nothing was started.
    StoppedDuring,
    /// The guest's companion lacks the command or the flag the read needs.
    Unsupported(String),
    /// The guest could not be asked: the reason.
    Unavailable(String),
}

impl Reached {
    /// The coverage status of the read: an at-rest machine is checked, since saying so is
    /// the read's answer.
    pub fn status(&self) -> CoverageStatus {
        match self {
            Reached::Answered(_) | Reached::AtRest(_) => CoverageStatus::Checked,
            Reached::Unsupported(_) => CoverageStatus::Unsupported,
            Reached::Failed(_) | Reached::StoppedDuring | Reached::Unavailable(_) => {
                CoverageStatus::Unavailable
            }
        }
    }

    /// The machine's state as the read found it.
    pub fn state(&self) -> &str {
        match self {
            Reached::AtRest(state) => state,
            Reached::StoppedDuring => "stopped",
            _ => "running",
        }
    }

    /// What a person or an agent reads about the read, naming the next action, for
    /// `machine`, read as `capability`.
    pub fn detail(&self, machine: &str, capability: &str) -> Option<String> {
        let bare = machine.rsplit('/').next().unwrap_or(machine);
        match self {
            Reached::Answered(_) => None,
            Reached::Failed(output) => Some(clip(&format!(
                "The guest command exited {}: {}",
                output.status,
                output.last_error_line()
            ))),
            Reached::AtRest(state) => Some(format!(
                "{machine} is {state}; a {capability} read starts nothing. Start it with machine.start.v1 (sw fleet wake {bare}), then read again."
            )),
            Reached::StoppedDuring => Some(format!(
                "{machine} stopped during the read; nothing was started. Start it with machine.start.v1 (sw fleet wake {bare}), then read again."
            )),
            Reached::Unsupported(why) => Some(format!(
                "{why} Update it with sw machine sync-cli {bare}, then read again."
            )),
            Reached::Unavailable(why) => Some(clip(&format!(
                "The guest read failed: {why}. Read again; if it keeps failing, check the machine with sw fleet."
            ))),
        }
    }
}

/// `text` cut to the detail limit at a character boundary.
pub fn clip(text: &str) -> String {
    if text.len() <= DETAIL {
        return text.to_owned();
    }
    let mut end = DETAIL;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// Asks the machine `command` names directly, without any secondary companion `--help` probe.
pub async fn ask_direct(guest: &Reach, command: RunRequest) -> Reached {
    match guest.run(command).await {
        Ok(Reply::NotRunning(state)) => Reached::AtRest(state.word().to_owned()),
        Ok(Reply::Ran(output)) if output.succeeded() => Reached::Answered(output),
        Ok(Reply::Ran(output)) => Reached::Failed(output),
        Err(error) => Reached::Unavailable(error.to_string()),
    }
}

/// Asks the machine `command` names; when it does not answer, asks for `help` and reads
/// whether its usage names `flag`.
pub async fn ask(guest: &Reach, command: RunRequest, help: RunRequest, flag: &str) -> Reached {
    let machine = command.machine.clone();
    let failure = match guest.run(command).await {
        Ok(Reply::NotRunning(state)) => return Reached::AtRest(state.word().to_owned()),
        Ok(Reply::Ran(output)) if output.succeeded() => return Reached::Answered(output),
        Ok(Reply::Ran(output)) => Ok(output),
        Err(error) => Err(error.to_string()),
    };
    match guest.run(help).await {
        Ok(Reply::NotRunning(_)) => Reached::StoppedDuring,
        Ok(Reply::Ran(usage)) if usage.succeeded() => {
            let text = String::from_utf8_lossy(&usage.stdout);
            match failure {
                _ if !text.contains(flag) => Reached::Unsupported(format!(
                    "The Somewhere companion in {machine} cannot answer {flag}."
                )),
                Ok(output) => Reached::Failed(output),
                Err(why) => Reached::Unavailable(why),
            }
        }
        Ok(Reply::Ran(_)) | Err(_) => Reached::Unavailable(match failure {
            Ok(output) => format!(
                "exit status {}: {}",
                output.status,
                output.last_error_line()
            ),
            Err(why) => why,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use sw_compute::{LookupContext, ProviderError};
    use sw_kernel_types::{Disposition, EffectFuture};

    use super::*;

    /// What the script answers: a reply, or an error.
    enum Scripted {
        Ran(RunOutput),
        NotRunning(MachineState),
        Failed(ProviderError),
    }

    struct Script(Mutex<VecDeque<Scripted>>);

    impl Executor for Script {
        fn run<'a>(
            &'a self,
            _: &'a OperationContext,
            _: RunRequest,
        ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
            let next = match self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .expect("a scripted answer")
            {
                Scripted::Ran(output) => Ok(RunReply::Ran(output.into())),
                Scripted::NotRunning(state) => Ok(RunReply::NotRunning { state }),
                Scripted::Failed(error) => Err(error),
            };
            Box::pin(async move { next })
        }

        fn reconcile<'a>(
            &'a self,
            _: &'a LookupContext,
            _: &'a RunRequest,
        ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
            unreachable!("a read looks nothing up")
        }
    }

    fn ran(status: i32, stdout: &str) -> Scripted {
        Scripted::Ran(RunOutput {
            status,
            stdout: stdout.into(),
            stderr: b"SW_X: it broke\n".to_vec(),
            truncated: false,
        })
    }

    fn op() -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                sw_kernel_types::OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
                sw_kernel_types::RestartCount::ZERO,
                1,
            ),
            sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
                jiff::Timestamp::UNIX_EPOCH,
                1,
            )),
            sw_kernel_types::CapabilityName::new("facts.observe.v1").unwrap(),
            None,
        )
    }

    fn reached(answers: Vec<Scripted>) -> Reached {
        let guest = Reach::new(Arc::new(Script(Mutex::new(answers.into()))), op());
        let command = RunRequest::home("int-7961", ["forge", "stack", "facts"], READ_TIMEOUT);
        let help = RunRequest::home(
            "int-7961",
            ["forge", "stack", "facts", "--help"],
            READ_TIMEOUT,
        );
        let mut future = std::pin::pin!(ask(&guest, command, help, "--groups"));
        match future
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(r) => r,
            std::task::Poll::Pending => panic!("pending"),
        }
    }

    #[test]
    fn a_guest_read_is_one_of_six_outcomes() {
        assert!(matches!(reached(vec![ran(0, "{}")]), Reached::Answered(_)));
        let at_rest = reached(vec![Scripted::NotRunning(MachineState::Stopped)]);
        assert_eq!(at_rest, Reached::AtRest("stopped".into()));
        assert_eq!(at_rest.status(), CoverageStatus::Checked);
        let detail = at_rest
            .detail("firecracker/int-7961", "facts.observe.v1")
            .unwrap();
        assert!(detail.contains("sw fleet wake int-7961"), "{detail}");
        assert!(matches!(
            reached(vec![ran(1, ""), ran(0, "usage: --groups")]),
            Reached::Failed(_)
        ));
        let old = reached(vec![ran(1, ""), ran(0, "usage: facts")]);
        assert_eq!(old.status(), CoverageStatus::Unsupported);
        assert!(
            old.detail("firecracker/int-7961", "facts.observe.v1")
                .unwrap()
                .contains("sw machine sync-cli int-7961")
        );
        assert_eq!(
            reached(vec![
                ran(1, ""),
                Scripted::NotRunning(MachineState::Stopped)
            ]),
            Reached::StoppedDuring
        );
        let failed = reached(vec![
            Scripted::Failed(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_READ_FAILED,
                message: "no route".into(),
            }),
            ran(2, ""),
        ]);
        assert!(
            matches!(&failed, Reached::Unavailable(why) if why.contains("no route")),
            "{failed:?}"
        );
        assert_eq!(failed.status(), CoverageStatus::Unavailable);
    }

    #[test]
    fn in_workspace_parameterizes_dir_and_in_stack_delegates_to_it() {
        let req = RunRequest::home("int-1", ["git", "status"], READ_TIMEOUT);
        let custom = in_workspace(req.clone(), "work/projects", "my-repo").unwrap();
        assert_eq!(
            custom.dir,
            sw_compute::RunDir::UnderHome(GuestPath::new("work/projects/my-repo").unwrap())
        );
        let root = in_workspace(req.clone(), ".", "my-repo").unwrap();
        assert_eq!(
            root.dir,
            sw_compute::RunDir::UnderHome(GuestPath::new("my-repo").unwrap())
        );
        let stack = in_stack(req, &GuestPath::new("frontend").unwrap()).unwrap();
        assert_eq!(
            stack.dir,
            sw_compute::RunDir::UnderHome(GuestPath::new("stack/frontend").unwrap())
        );
        assert!(
            in_workspace(
                RunRequest::home("int-1", ["pwd"], READ_TIMEOUT),
                "../bad",
                "r"
            )
            .is_err()
        );
    }
}
