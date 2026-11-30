//! Verb 5, run a command (provider-kinds.md, "The eight verbs"): one argument vector in a
//! running machine, in the guest user's home or under it, with optional standard input
//! bytes, under a timeout. [`Executor::run`](crate::Executor::run) never starts a machine. A
//! machine that is not running answers [`RunReply::NotRunning`] with its state, and nothing
//! runs, so a read never wakes a sleeping machine and never keeps an idle one awake.
//!
//! A command that ran and exited non-zero is an answer with its status, not an error: the
//! caller decides what the status means. An error is a command that could not be run or
//! answered.
//!
//! A kind is told nothing of what the command means. The directory is a clean relative path
//! under the guest user's home, and the family that knows a checkout's layout names it.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_kernel_types::EffectFuture;

use crate::error::{ProviderError, reason};
use crate::identity::{Action, MachineState};

/// A clean relative path under the guest user's home: no leading or trailing slash, no
/// empty, `.` or `..` part, and only letters, digits, `-`, `_` and `.` in each part.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct GuestPath(String);

/// Why a text is not a guest path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{0:?} is not a path under the guest user's home: a relative path such as work/app, with no . or .. part"
)]
pub struct InvalidGuestPath(pub String);

impl GuestPath {
    pub fn new(text: impl Into<String>) -> Result<Self, InvalidGuestPath> {
        let text = text.into();
        let clean = !text.is_empty()
            && text.len() <= 256
            && !text.starts_with('/')
            && !text.ends_with('/')
            && text.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            });
        if clean {
            Ok(Self(text))
        } else {
            Err(InvalidGuestPath(text))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `other` under this path.
    pub fn join(&self, other: &GuestPath) -> Result<GuestPath, InvalidGuestPath> {
        Self::new(format!("{}/{}", self.0, other.0))
    }
}

impl TryFrom<String> for GuestPath {
    type Error = InvalidGuestPath;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(text)
    }
}

impl From<GuestPath> for String {
    fn from(path: GuestPath) -> Self {
        path.0
    }
}

impl fmt::Display for GuestPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where in the guest a command runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunDir {
    /// The guest user's home.
    Home,
    /// A directory under the guest user's home.
    UnderHome(GuestPath),
}

impl RunDir {
    /// The directory as an absolute path, under `home`.
    pub fn under(&self, home: &str) -> String {
        match self {
            RunDir::Home => home.to_owned(),
            RunDir::UnderHome(path) => format!("{home}/{path}"),
        }
    }
}

/// A terminal window's dimensions in character cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSize {
    pub cols: u16,
    pub rows: u16,
}

/// Interactive terminal settings requested for a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Terminal {
    pub size: TerminalSize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
}

/// One command for a running machine: the machine as its instance lists it, an argument
/// vector, never a shell string, where it runs, the bytes for its standard input, optional
/// interactive terminal settings, and how long it may take.
/// Whether a command's output is buffered until exit or streamed live over the daemon's
/// terminal channel (without allocating a PTY when `terminal` is `None`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecIo {
    #[default]
    Batch,
    Stream,
}

impl ExecIo {
    fn is_batch(&self) -> bool {
        matches!(self, ExecIo::Batch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRequest {
    pub machine: String,
    pub argv: Vec<String>,
    pub dir: RunDir,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Sends the command over the kind's protected credential channel where it has one
    /// (such as Firecracker's `credential-control` stream). Kinds without a separate
    /// channel run it on their normal exec channel.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub credentials: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<Terminal>,
    /// Requests live non-PTY stdout/stderr/stdin streaming where the provider supports it.
    #[serde(default, skip_serializing_if = "ExecIo::is_batch")]
    pub io: ExecIo,
    pub timeout: SignedDuration,
}

impl RunRequest {
    /// `argv` in the guest user's home of `machine` under `timeout`, with no standard input.
    pub fn home<I, S>(machine: impl Into<String>, argv: I, timeout: SignedDuration) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            machine: machine.into(),
            argv: argv.into_iter().map(Into::into).collect(),
            dir: RunDir::Home,
            stdin: None,
            env: BTreeMap::new(),
            credentials: false,
            terminal: None,
            io: ExecIo::Batch,
            timeout,
        }
    }

    /// Requests live stdout/stderr/stdin streaming without allocating a PTY.
    #[must_use]
    pub fn with_stream(mut self) -> Self {
        self.io = ExecIo::Stream;
        self
    }

    /// The same command in `path` under the guest user's home.
    #[must_use]
    pub fn under_home(mut self, path: GuestPath) -> Self {
        self.dir = RunDir::UnderHome(path);
        self
    }

    /// Attaches `bytes` as the command's standard input.
    #[must_use]
    pub fn with_stdin(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(bytes.into());
        self
    }

    /// Adds environment variables for the command.
    #[must_use]
    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env.extend(env);
        self
    }

    /// Marks the command for the kind's protected credential channel where it has one.
    #[must_use]
    pub fn with_credentials(mut self) -> Self {
        self.credentials = true;
        self
    }

    /// Requests a PTY with `terminal` for this command.
    #[must_use]
    pub fn with_terminal(mut self, terminal: Terminal) -> Self {
        self.terminal = Some(terminal);
        self
    }

    /// The action refusals and faults name.
    pub fn action(&self) -> Action {
        Action::EXEC
    }
}

/// How a machine answered a command.
#[derive(Debug)]
pub enum RunReply {
    /// The command ran. A non-zero exit is an answer, not an error.
    Ran(ExecSession),
    /// The machine is not running, in the state named. Nothing ran and nothing was started.
    NotRunning { state: MachineState },
}

/// One piece of a command's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecChunk {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// Output past the kind's cap was dropped. The exit follows.
    Truncated,
    /// The command ended with this status. Nothing follows.
    Exit(i32),
}

/// A command's output stream.
pub trait ExecStream: Send {
    /// The next chunk, or none once the stream has ended.
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>>;
}

/// Live input and window-size control for a running interactive command.
pub trait ExecControl: Send + Sync {
    /// Writes bytes to the running command's standard input / PTY master.
    fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>>;

    /// Updates the PTY window size for the running command.
    fn resize(&self, size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>>;

    /// Closes the command's standard input stream.
    fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>>;
}

/// Unix-socket PTY attach descriptor returned by a sandboxed bundle provider (such as
/// `sw-kind-docker`) after validating and creating a guest PTY exec instance. The daemon
/// validates `socket` against the instance's socket allowlist and upgrades `start_path` directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TtyAttach {
    pub socket: std::path::PathBuf,
    pub start_path: String,
    pub resize_path: String,
    pub inspect_path: String,
}

/// A command's session: its output as it comes, plus optional live input/resize control
/// or a validated Unix-socket PTY attach descriptor.
pub struct ExecSession {
    pub stream: Box<dyn ExecStream>,
    pub control: Option<Box<dyn ExecControl>>,
    pub attach: Option<TtyAttach>,
}

impl fmt::Debug for ExecSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecSession")
            .field("interactive", &self.control.is_some())
            .field("attach", &self.attach.is_some())
            .finish_non_exhaustive()
    }
}

/// Output a kind already holds whole, handed out in order.
#[derive(Debug)]
struct Replay(VecDeque<ExecChunk>);

impl ExecStream for Replay {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        let chunk = self.0.pop_front().map(Ok);
        Box::pin(async move { chunk })
    }
}

impl ExecSession {
    /// A session over output a kind already holds whole.
    pub fn replay(chunks: impl IntoIterator<Item = ExecChunk>) -> Self {
        Self {
            stream: Box::new(Replay(chunks.into_iter().collect())),
            control: None,
            attach: None,
        }
    }

    /// A session over a live output stream with no interactive stdin/resize control.
    pub fn stream(stream: Box<dyn ExecStream>) -> Self {
        Self {
            stream,
            control: None,
            attach: None,
        }
    }

    /// An interactive session with live output streaming and stdin/resize control.
    pub fn interactive(stream: Box<dyn ExecStream>, control: Box<dyn ExecControl>) -> Self {
        Self {
            stream,
            control: Some(control),
            attach: None,
        }
    }

    /// A session carrying a validated Unix-socket PTY attach descriptor for the bundle host.
    pub fn attach_tty(attach: TtyAttach) -> Self {
        Self {
            stream: Box::new(Replay(VecDeque::new())),
            control: None,
            attach: Some(attach),
        }
    }

    /// The command's whole output, read to its exit. A stream that ends with no exit is a
    /// failure of the kind, not an answer.
    pub async fn output(mut self) -> Result<RunOutput, ProviderError> {
        if let Some(control) = self.control.take() {
            let _ = control.close_stdin().await;
        }
        let mut output = RunOutput {
            status: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated: false,
        };
        while let Some(chunk) = self.stream.next().await {
            match chunk? {
                ExecChunk::Stdout(bytes) => output.stdout.extend(bytes),
                ExecChunk::Stderr(bytes) => output.stderr.extend(bytes),
                ExecChunk::Truncated => output.truncated = true,
                ExecChunk::Exit(status) => {
                    output.status = status;
                    return Ok(output);
                }
            }
        }
        Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: "the command's output ended with no exit status".into(),
        })
    }
}

/// What a command that ran printed and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Output past the cap was dropped.
    pub truncated: bool,
}

impl RunOutput {
    /// Whether the command exited zero.
    pub fn succeeded(&self) -> bool {
        self.status == 0
    }

    /// The last non-empty line of its standard error, for a message.
    pub fn last_error_line(&self) -> String {
        String::from_utf8_lossy(&self.stderr)
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("no message")
            .to_owned()
    }
}

impl From<RunOutput> for ExecSession {
    fn from(output: RunOutput) -> Self {
        let mut chunks = Vec::with_capacity(4);
        if !output.stdout.is_empty() {
            chunks.push(ExecChunk::Stdout(output.stdout));
        }
        if !output.stderr.is_empty() {
            chunks.push(ExecChunk::Stderr(output.stderr));
        }
        if output.truncated {
            chunks.push(ExecChunk::Truncated);
        }
        chunks.push(ExecChunk::Exit(output.status));
        ExecSession::replay(chunks)
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn now<T>(future: impl std::future::Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the call waited"),
        }
    }

    #[test]
    fn a_guest_path_stays_under_the_home() {
        assert!(GuestPath::new("work/tools/app").is_ok());
        assert!(GuestPath::new("app").is_ok());
        for bad in [
            "",
            "/etc",
            "a/../b",
            "..",
            "a//b",
            "a/",
            "has space",
            "a/./b",
            "$(x)",
        ] {
            assert!(GuestPath::new(bad).is_err(), "{bad}");
        }
        let work = GuestPath::new("work").unwrap();
        assert_eq!(
            work.join(&GuestPath::new("app").unwrap()).unwrap(),
            GuestPath::new("work/app").unwrap()
        );
        assert_eq!(
            RunDir::UnderHome(GuestPath::new("work/app").unwrap()).under("/home/me"),
            "/home/me/work/app"
        );
        assert_eq!(RunDir::Home.under("/root"), "/root");
    }

    #[test]
    fn a_whole_output_reads_back_as_it_was_and_a_stream_needs_its_exit() {
        let output = RunOutput {
            status: 3,
            stdout: b"out".to_vec(),
            stderr: b"first\nlast\n\n".to_vec(),
            truncated: true,
        };
        let back = now(ExecSession::from(output.clone()).output()).expect("an exit");
        assert_eq!(back, output);
        assert_eq!(back.last_error_line(), "last");
        assert!(!back.succeeded());
        let cut = now(ExecSession::replay([ExecChunk::Stdout(b"x".to_vec())]).output());
        assert!(cut.is_err(), "{cut:?}");
    }

    #[test]
    fn a_request_reads_back_as_it_was_written() {
        let request = RunRequest::home("m", ["sh", "-c", "exit 3"], SignedDuration::from_secs(5))
            .under_home(GuestPath::new("work").unwrap())
            .with_stdin(b"payload".to_vec())
            .with_env(BTreeMap::from([(
                "SOMEWHERE_BRANCH".into(),
                "INT-1".into(),
            )]))
            .with_credentials();
        let text = serde_json::to_string(&request).unwrap();
        assert_eq!(
            serde_json::from_str::<RunRequest>(&text).unwrap(),
            request,
            "{text}"
        );
        assert!(serde_json::from_str::<GuestPath>(r#""../etc""#).is_err());
    }
}
