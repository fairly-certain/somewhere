//! The fake guest (R2 commit 15): commands in a running fake machine, answered from the
//! answers its instance's configuration names, as the evaluation's task worlds set them.
//! A command is answered by the first answer whose every `when` argument is one of the
//! command's, with that answer's JSON on standard output and its status, 0 unless it names
//! one. A facts read no answer matches prints the guest's own facts, as Go's evaluation
//! world wrote them; `sh -c 'exit N'` exits N, as a shell does; any other command prints
//! `{}`. A machine that is not running answers that it is not, and nothing runs, as a real
//! guest does.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Digest as _;
use sw_compute::{
    ExecChunk, ExecControl, ExecSession, ExecStream, ProviderError, ProviderRefusal, RunOutput,
    RunReply, RunRequest, TerminalSize,
};
use sw_kernel_types::EffectFuture;

use crate::Fake;

/// One configured answer: the arguments a command must carry, what it prints and how it
/// exits.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Answer {
    #[serde(default)]
    pub(crate) when: Vec<String>,
    pub(crate) answer: Value,
    #[serde(default)]
    pub(crate) status: i32,
}

impl Answer {
    fn matches(&self, argv: &[String]) -> bool {
        self.when.iter().all(|arg| argv.contains(arg))
    }
}

impl Fake {
    /// The guest's answer to `request` in a listed machine: not running, or what the command
    /// printed and how it exited.
    pub(crate) fn answer(&self, request: &RunRequest) -> Result<RunReply, ProviderError> {
        let state = self.lock();
        let machine = request.machine.as_str();
        let name = machine.rsplit('/').next().unwrap_or(machine);
        let Some(resource) = state.resources.get(name) else {
            return Err(ProviderError::from(
                ProviderRefusal::new(
                    sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                    format!("the fake lists no machine {machine}"),
                )
                .action(request.action())
                .resource(machine),
            ));
        };
        if resource.state != sw_compute::MachineState::Running {
            return Ok(RunReply::NotRunning {
                state: resource.state.clone(),
            });
        }
        let argv = &request.argv;
        let matched_answer = state
            .guest
            .iter()
            .find(|a| a.matches(argv))
            .map(|a| (a.status, a.answer.to_string()));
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
            return Ok(RunReply::Ran(ExecSession::interactive(
                Box::new(FakeInteractiveStream(Arc::clone(&shared))),
                Box::new(FakeInteractiveControl(shared)),
            )));
        }
        let (status, printed) = match matched_answer {
            Some(pair) => pair,
            None if is_facts(argv) => (0, facts(name, argv, state.checkouts.get(name)).to_string()),
            None => match stdin_digest_of(argv, request.stdin.as_deref()) {
                Some(reply) => (0, reply),
                None => match exit_of(argv) {
                    Some(status) => (status, String::new()),
                    None => (0, "{}".to_owned()),
                },
            },
        };
        let mut session: ExecSession = RunOutput {
            status,
            stdout: printed.into_bytes(),
            stderr: Vec::new(),
            truncated: false,
        }
        .into();
        if let Some(terminal) = &request.terminal {
            let shared = Arc::new(Mutex::new(FakeInteractiveState {
                pending: VecDeque::new(),
                closed: true,
                last_size: Some(terminal.size),
            }));
            session.control = Some(Box::new(FakeInteractiveControl(shared)));
        }
        Ok(RunReply::Ran(session))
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
