//! The fake guest (R2 commit 15): commands in a running fake machine, answered from the
//! answers its instance's configuration names, as the evaluation's task worlds set them, or
//! backed by a real host temporary directory when `guest_root` is configured.
//!
//! A command is answered by the first answer whose every `when` argument is one of the
//! command's. By default `answer` is JSON-serialized to standard output; setting `raw: true`,
//! `stdout`, or `raw_bytes` emits unquoted raw bytes instead (and optional `stderr`). A facts
//! read no answer matches prints the guest's own facts, as Go's evaluation world wrote them;
//! when `guest_root` is configured (per machine or per instance), unmatched commands execute
//! against that real directory via `Deps::process` so `workspace.read.v1`, `workspace.patch.v1`
//! (`verify` + `revert_on_verify_failure`), live route files, and symlink confinement run
//! against real bytes; otherwise `sh -c 'exit N'` exits N, as a shell does, and any other
//! command prints `{}`. A machine that is not running answers that it is not, and nothing runs,
//! as a real guest does.

use std::collections::VecDeque;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Digest as _;
use sw_compute::{
    Action, ExecChunk, ExecControl, ExecSession, ExecStream, ProcessError, ProcessRequest,
    ProcessRunner, ProviderError, ProviderRefusal, RunDir, RunOutput, RunReply, RunRequest,
    TerminalSize, reason,
};
use sw_kernel_types::EffectFuture;

use crate::Fake;

/// Maximum bytes captured per stream when executing against a real `guest_root`.
const GUEST_ROOT_OUTPUT_CAP: usize = 4 << 20;

/// One configured answer: the arguments a command must carry, what it prints and how it
/// exits.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Answer {
    #[serde(default)]
    pub(crate) when: Vec<String>,
    #[serde(default)]
    pub(crate) answer: Option<Value>,
    /// When true, a string `answer` is written to stdout as raw UTF-8 bytes without JSON
    /// quoting.
    #[serde(default)]
    pub(crate) raw: bool,
    /// Optional raw UTF-8 stdout bytes (never JSON-quoted); takes precedence over `answer`
    /// unless `raw_bytes` is also set.
    #[serde(default)]
    pub(crate) stdout: Option<String>,
    /// Optional arbitrary binary stdout bytes (never JSON-quoted); takes precedence over
    /// `stdout` and `answer`.
    #[serde(default)]
    pub(crate) raw_bytes: Option<Vec<u8>>,
    /// Optional raw stderr bytes.
    #[serde(default)]
    pub(crate) stderr: Option<String>,
    #[serde(default)]
    pub(crate) status: i32,
}

impl Answer {
    fn matches(&self, argv: &[String]) -> bool {
        self.when.iter().all(|arg| argv.contains(arg))
    }

    fn render(&self) -> (i32, Vec<u8>, Vec<u8>) {
        let stdout = if let Some(bytes) = &self.raw_bytes {
            bytes.clone()
        } else if let Some(text) = &self.stdout {
            text.as_bytes().to_vec()
        } else if let Some(val) = &self.answer {
            if self.raw {
                match val {
                    Value::String(s) => s.as_bytes().to_vec(),
                    other => other.to_string().into_bytes(),
                }
            } else {
                val.to_string().into_bytes()
            }
        } else {
            Vec::new()
        };
        let stderr = self
            .stderr
            .as_deref()
            .map_or_else(Vec::new, |s| s.as_bytes().to_vec());
        (self.status, stdout, stderr)
    }
}

/// Immediate guest resolution before any optional async `guest_root` host execution.
enum GuestPlan {
    Immediate(RunReply),
    RunInRoot {
        home: PathBuf,
        runner: Option<Arc<dyn ProcessRunner>>,
    },
}

fn guest_home_for(state: &crate::state::State, name: &str) -> Option<PathBuf> {
    if let Some(root) = state.machine_guest_roots.get(name) {
        return Some(root.clone());
    }
    let root = state.guest_root.as_ref()?;
    let per_machine = root.join(name);
    if per_machine.is_dir() {
        Some(per_machine)
    } else {
        Some(root.clone())
    }
}

fn resolve_cwd(home: &Path, dir: &RunDir) -> Result<PathBuf, ProviderError> {
    let escape = |rel: &str, detail: &str| {
        ProviderError::from(
            ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                format!("guest path {rel:?} {detail}"),
            )
            .action(Action::EXEC),
        )
    };
    match dir {
        RunDir::Home => Ok(home.to_path_buf()),
        RunDir::UnderHome(rel) => {
            let rel_path = Path::new(rel.as_str());
            if rel_path.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            }) {
                return Err(escape(rel.as_str(), "escapes guest_root"));
            }
            // Walk every path component under `home` without following symlinks so a symlinked
            // workspace root or repository (`evil_root -> ../outside`, `dir_escape -> /etc`) can
            // never escape `guest_root`.
            let mut cur = home.to_path_buf();
            for component in rel_path.components() {
                let Component::Normal(segment) = component else {
                    continue;
                };
                cur.push(segment);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(escape(
                            rel.as_str(),
                            "traverses or names a symbolic link and escapes guest_root",
                        ));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) => break,
                }
            }
            let target = home.join(rel_path);
            if let (Ok(canon_home), Ok(canon_target)) =
                (std::fs::canonicalize(home), std::fs::canonicalize(&target))
                && !canon_target.starts_with(&canon_home)
            {
                return Err(escape(
                    rel.as_str(),
                    "resolves outside guest_root after canonicalization",
                ));
            }
            Ok(target)
        }
    }
}

fn attach_terminal_control(session: &mut ExecSession, request: &RunRequest) {
    if let Some(terminal) = &request.terminal {
        let shared = Arc::new(Mutex::new(FakeInteractiveState {
            pending: VecDeque::new(),
            closed: true,
            last_size: Some(terminal.size),
        }));
        session.control = Some(Box::new(FakeInteractiveControl(shared)));
    }
}

impl Fake {
    /// Plans how the guest answers `request` while holding the lock, returning either an
    /// immediate reply or the `guest_root` + runner needed to execute asynchronously after
    /// dropping the lock.
    fn plan_answer(&self, request: &RunRequest) -> Result<GuestPlan, ProviderError> {
        let state = self.lock();
        let machine = request.machine.as_str();
        let name = machine.rsplit('/').next().unwrap_or(machine);
        let Some(resource) = state.resources.get(name) else {
            return Err(ProviderError::from(
                ProviderRefusal::new(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("the fake lists no machine {machine}"),
                )
                .action(request.action())
                .resource(machine),
            ));
        };
        if resource.state != sw_compute::MachineState::Running {
            return Ok(GuestPlan::Immediate(RunReply::NotRunning {
                state: resource.state.clone(),
            }));
        }
        let argv = &request.argv;
        let matched_answer = state
            .guest
            .iter()
            .find(|a| a.matches(argv))
            .map(Answer::render);
        if request.terminal.is_some()
            && matched_answer.is_none()
            && exit_of(argv).is_none()
            && !is_facts(argv)
        {
            let shared = Arc::new(Mutex::new(FakeInteractiveState {
                pending: VecDeque::new(),
                closed: false,
                last_size: request.terminal.as_ref().map(|t| t.size),
            }));
            return Ok(GuestPlan::Immediate(RunReply::Ran(
                ExecSession::interactive(
                    Box::new(FakeInteractiveStream(Arc::clone(&shared))),
                    Box::new(FakeInteractiveControl(shared)),
                ),
            )));
        }
        if let Some((status, stdout, stderr)) = matched_answer {
            let mut session: ExecSession = RunOutput {
                status,
                stdout,
                stderr,
                truncated: false,
            }
            .into();
            attach_terminal_control(&mut session, request);
            return Ok(GuestPlan::Immediate(RunReply::Ran(session)));
        }
        if is_facts(argv) {
            let mut session: ExecSession = RunOutput {
                status: 0,
                stdout: facts(name, argv, state.checkouts.get(name))
                    .to_string()
                    .into_bytes(),
                stderr: Vec::new(),
                truncated: false,
            }
            .into();
            attach_terminal_control(&mut session, request);
            return Ok(GuestPlan::Immediate(RunReply::Ran(session)));
        }
        if let Some(reply) = stdin_digest_of(argv, request.stdin.as_deref()) {
            let mut session: ExecSession = RunOutput {
                status: 0,
                stdout: reply.into_bytes(),
                stderr: Vec::new(),
                truncated: false,
            }
            .into();
            attach_terminal_control(&mut session, request);
            return Ok(GuestPlan::Immediate(RunReply::Ran(session)));
        }
        if let Some((stdout, stderr)) = binary_output_of(argv) {
            let mut session: ExecSession = RunOutput {
                status: 0,
                stdout: stdout.to_vec(),
                stderr: stderr.to_vec(),
                truncated: false,
            }
            .into();
            attach_terminal_control(&mut session, request);
            return Ok(GuestPlan::Immediate(RunReply::Ran(session)));
        }
        if let Some(home) = guest_home_for(&state, name) {
            return Ok(GuestPlan::RunInRoot {
                home,
                runner: state.process.clone(),
            });
        }
        let (status, stdout) = match exit_of(argv) {
            Some(status) => (status, Vec::new()),
            None => (0, b"{}".to_vec()),
        };
        let mut session: ExecSession = RunOutput {
            status,
            stdout,
            stderr: Vec::new(),
            truncated: false,
        }
        .into();
        attach_terminal_control(&mut session, request);
        Ok(GuestPlan::Immediate(RunReply::Ran(session)))
    }

    /// The guest's answer to `request` in a listed machine: not running, configured answer,
    /// facts, or real command execution inside `guest_root`.
    pub(crate) fn answer_async(
        &self,
        request: RunRequest,
    ) -> EffectFuture<'_, Result<RunReply, ProviderError>> {
        match self.plan_answer(&request) {
            Ok(GuestPlan::Immediate(reply)) => Box::pin(std::future::ready(Ok(reply))),
            Err(err) => Box::pin(std::future::ready(Err(err))),
            Ok(GuestPlan::RunInRoot { home, runner }) => Box::pin(async move {
                if request.argv.is_empty() {
                    let mut session: ExecSession = RunOutput {
                        status: 0,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        truncated: false,
                    }
                    .into();
                    attach_terminal_control(&mut session, &request);
                    return Ok(RunReply::Ran(session));
                }
                let Some(runner) = runner else {
                    return Err(ProviderError::Failed {
                        reason: reason::SW_PROVIDER_CONFIGURATION,
                        message: "fake guest_root execution requires Deps::process (ProcessRunner)"
                            .to_owned(),
                    });
                };
                let cwd = resolve_cwd(&home, &request.dir)?;
                let mut args = Vec::with_capacity(request.env.len() + request.argv.len() + 6);
                args.push(format!("HOME={}", home.display()));
                for (k, v) in &request.env {
                    if !k.is_empty() && !k.contains('=') && !k.starts_with('-') {
                        args.push(format!("{k}={v}"));
                    }
                }
                args.push("sh".to_owned());
                args.push("-c".to_owned());
                args.push(r#"cd -- "$1" || exit 127; shift; exec "$@""#.to_owned());
                args.push("sw-fake-guest".to_owned());
                args.push(cwd.display().to_string());
                args.extend(request.argv.clone());
                let proc_req = ProcessRequest {
                    program: PathBuf::from("env"),
                    args,
                    stdin: request.stdin.clone(),
                    timeout: request.timeout,
                    output_cap: GUEST_ROOT_OUTPUT_CAP,
                };
                let output = runner.run(proc_req).await.map_err(|err| match err {
                    ProcessError::Timeout { .. } => ProviderError::refused(
                        reason::SW_PROVIDER_TIMEOUT,
                        Action::EXEC,
                        err.to_string(),
                    ),
                    ProcessError::Spawn { .. } | ProcessError::Io { .. } => ProviderError::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: err.to_string(),
                    },
                })?;
                let mut session: ExecSession = RunOutput {
                    status: output.status,
                    stdout: output.stdout,
                    stderr: output.stderr,
                    truncated: output.truncated > 0,
                }
                .into();
                attach_terminal_control(&mut session, &request);
                Ok(RunReply::Ran(session))
            }),
        }
    }
}

struct FakeInteractiveState {
    pending: VecDeque<ExecChunk>,
    closed: bool,
    last_size: Option<TerminalSize>,
}

struct FakeInteractiveStream(Arc<Mutex<FakeInteractiveState>>);

impl ExecStream for FakeInteractiveStream {
    fn next(&mut self) -> EffectFuture<'_, Option<Result<ExecChunk, ProviderError>>> {
        let next = self.0.lock().ok().and_then(|mut s| {
            if let Some(chunk) = s.pending.pop_front() {
                return Some(Ok(chunk));
            }
            if s.closed {
                s.closed = false;
                return Some(Ok(ExecChunk::Exit(0)));
            }
            None
        });
        Box::pin(async move { next })
    }
}

struct FakeInteractiveControl(Arc<Mutex<FakeInteractiveState>>);

impl ExecControl for FakeInteractiveControl {
    fn write_stdin(&self, bytes: Vec<u8>) -> EffectFuture<'_, Result<(), ProviderError>> {
        if let Ok(mut s) = self.0.lock()
            && !bytes.is_empty()
        {
            s.pending.push_back(ExecChunk::Stdout(bytes));
        }
        Box::pin(async move { Ok(()) })
    }

    fn resize(&self, size: TerminalSize) -> EffectFuture<'_, Result<(), ProviderError>> {
        if let Ok(mut s) = self.0.lock() {
            s.last_size = Some(size);
        }
        Box::pin(async move { Ok(()) })
    }

    fn close_stdin(&self) -> EffectFuture<'_, Result<(), ProviderError>> {
        if let Ok(mut s) = self.0.lock() {
            s.closed = true;
        }
        Box::pin(async move { Ok(()) })
    }
}

/// The status of `sh -c 'exit N'`, the one shell script the fake guest runs.
fn exit_of(argv: &[String]) -> Option<i32> {
    match argv {
        [sh, c, script] if sh == "sh" && c == "-c" => {
            script.trim().strip_prefix("exit ")?.trim().parse().ok()
        }
        _ => None,
    }
}

/// Evaluates the conformance binary-stdin digest script on `stdin`, printing `<len> <sha256>\n`.
fn stdin_digest_of(argv: &[String], stdin: Option<&[u8]>) -> Option<String> {
    match argv {
        [sh, c, script]
            if sh == "sh"
                && c == "-c"
                && script.contains("forge-stdin-check-$$")
                && script.contains("sha256sum") =>
        {
            let bytes = stdin.unwrap_or(&[]);
            let digest: String = sha2::Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            Some(format!("{} {digest}\n", bytes.len()))
        }
        _ => None,
    }
}

/// Evaluates the conformance binary-output script on non-UTF-8 stdout and stderr bytes.
fn binary_output_of(argv: &[String]) -> Option<(&'static [u8], &'static [u8])> {
    match argv {
        [sh, c, script]
            if sh == "sh"
                && c == "-c"
                && script == r"printf '\377\000\001\002ok'; printf '\376\000err' >&2" =>
        {
            Some((
                &[0xff, 0x00, 0x01, 0x02, 0x6f, 0x6b],
                &[0xfe, 0x00, 0x65, 0x72, 0x72],
            ))
        }
        _ => None,
    }
}

/// Whether a command is a read of the guest's facts (`sh -c ... sw-facts ...`).
fn is_facts(argv: &[String]) -> bool {
    argv.len() >= 4 && argv[0] == "sh" && argv[1] == "-c" && argv[3] == "sw-facts"
}

/// The groups a facts document can hold, in the companion's order.
const GROUPS: [&str; 7] = [
    "identity",
    "checkout",
    "toolchain",
    "listeners",
    "readiness",
    "database",
    "configuration",
];

/// The guest's `forge stack facts` document as a current companion writes it: the identity
/// always, and the checkout of the repository asked for, named by its path or directory
/// name, as the machine's last repositories stage left it. The fake guest observes nothing
/// else, so it names every other group unchecked. Without a repository, or before a stage
/// checked one out, the document has no checkout, as a real guest's has none without
/// `--repo`.
fn facts(name: &str, argv: &[String], checkouts: Option<&Vec<Value>>) -> Value {
    let after = |flag: &str| {
        argv.iter()
            .position(|a| a == flag)
            .and_then(|i| argv.get(i + 1))
            .map(String::as_str)
    };
    let repo = after("--repo");
    let asked: Vec<&str> = after("--groups").map_or_else(Vec::new, |g| g.split(',').collect());
    let boot = format!("boot-{name}");
    let with_checkout = asked.is_empty() || asked.contains(&"checkout");
    let mut groups = vec!["identity"];
    if with_checkout {
        groups.push("checkout");
    }
    let mut unchecked = vec!["client", "capabilities", "credentials"];
    unchecked.extend(
        GROUPS
            .iter()
            .filter(|g| **g != "identity" && **g != "checkout"),
    );
    let mut document = json!({
        "schema": "sw.session-facts/1",
        "collected_at": "2026-11-07T09:00:00Z",
        "identity": {"hostname": name, "boot_id": boot, "sw_version": "fake"},
        "toolchain": [],
        "components": [],
        "database": {"known": false, "mode": "unknown", "ready": false},
        "freshness": {"boot": boot},
        "groups": groups,
        "unchecked": unchecked,
    });
    let (Some(repo), true) = (repo, with_checkout) else {
        return document;
    };
    let text = |c: &Value, member: &str| c.get(member).and_then(Value::as_str).map(str::to_owned);
    let found = checkouts.into_iter().flatten().find(|c| {
        text(c, "path").is_some_and(|path| path == repo || path.rsplit('/').next() == Some(repo))
    });
    if let Some(c) = found {
        let commit = text(c, "commit");
        document["checkout"] = json!({
            "path": text(c, "path"),
            "present": true,
            "branch": text(c, "selected"),
            "commit": commit,
        });
        document["freshness"]["checkout"] = json!(commit);
    }
    document
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_compute::GuestPath;

    #[test]
    fn resolve_cwd_refuses_symlinked_root_and_repository_escapes() {
        let base = std::env::temp_dir().join(format!("sw-fake-guest-cwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let home = base.join("guest_root");
        let outside = base.join("outside");
        std::fs::create_dir_all(home.join("stack/real_repo")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        std::os::unix::fs::symlink(&outside, home.join("evil_root")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("stack/evilrepo")).unwrap();
        std::os::unix::fs::symlink("/etc", home.join("dir_escape")).unwrap();

        // Legitimate home and nested directories pass.
        assert_eq!(resolve_cwd(&home, &RunDir::Home).unwrap(), home);
        assert_eq!(
            resolve_cwd(
                &home,
                &RunDir::UnderHome(GuestPath::new("stack/real_repo").unwrap())
            )
            .unwrap(),
            home.join("stack/real_repo")
        );

        // Symlinked root, symlinked repository, nested path under symlink, and /etc symlink are refused.
        for escaping in ["evil_root", "evil_root/sub", "stack/evilrepo", "dir_escape"] {
            let err = resolve_cwd(&home, &RunDir::UnderHome(GuestPath::new(escaping).unwrap()))
                .expect_err(&format!("{escaping} must be refused"));
            assert!(
                err.to_string().contains("symbolic link") || err.to_string().contains("escapes"),
                "unexpected error for {escaping}: {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
