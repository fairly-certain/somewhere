//! Command fakes behind the kind's process runner. [`Replay`] answers each argument vector
//! with the output recorded for it on the Mac. [`FakeTools`] is a `container` service that
//! answers as the recordings do: the listing, a boot, its probe, a stop, the runtime helpers
//! `ps` lists and `kill` ends, with the conformance suite's fault points. Both answer on the
//! first poll unless a fault holds the command, so a test can poll them with a no-op waker
//! and move its manual clock.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use sw_compute::{
    Fault, FaultKind, Faults, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner,
};
use sw_kernel_types::EffectFuture;

/// A recorded command and its output.
pub(crate) fn recorded(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/tools")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).expect("a recorded command");
    serde_json::from_str(&text).expect("a recorded command is JSON")
}

fn output(status: i32, stdout: &str, stderr: &str) -> ProcessOutput {
    output_bytes(
        status,
        stdout.as_bytes().to_vec(),
        stderr.as_bytes().to_vec(),
    )
}

fn output_bytes(status: i32, stdout: Vec<u8>, stderr: Vec<u8>) -> ProcessOutput {
    ProcessOutput {
        status,
        stdout,
        stderr,
        truncated: 0,
    }
}

fn argv(request: &ProcessRequest) -> Vec<String> {
    let mut argv = vec![request.program.display().to_string()];
    argv.extend(request.args.iter().cloned());
    argv
}

/// Answers each argument vector with its recording, and records what it was asked.
#[derive(Debug, Default)]
pub(crate) struct Replay {
    by_argv: BTreeMap<Vec<String>, ProcessOutput>,
    pub(crate) seen: Mutex<Vec<ProcessRequest>>,
}

impl Replay {
    pub(crate) fn of(names: &[&str]) -> Arc<Self> {
        let mut by_argv = BTreeMap::new();
        for name in names {
            let record = recorded(name);
            let argv: Vec<String> = serde_json::from_value(record["argv"].clone()).expect("argv");
            let status = i32::try_from(record["status"].as_i64().expect("a status")).expect("i32");
            by_argv.insert(
                argv,
                output(
                    status,
                    record["stdout"].as_str().unwrap_or_default(),
                    record["stderr"].as_str().unwrap_or_default(),
                ),
            );
        }
        Arc::new(Self {
            by_argv,
            seen: Mutex::new(Vec::new()),
        })
    }
}

impl ProcessRunner for Replay {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let answer =
            self.by_argv
                .get(&argv(&request))
                .cloned()
                .ok_or_else(|| ProcessError::Spawn {
                    program: request.program.display().to_string(),
                    message: format!("nothing recorded for {:?}", argv(&request)),
                });
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request);
        Box::pin(async move { answer })
    }
}

#[derive(Default)]
struct State {
    /// Each machine's listing entry, by name.
    machines: BTreeMap<String, Value>,
    /// The runtime helpers serving each machine, by PID.
    helpers: BTreeMap<u32, String>,
    /// Machines whose helper outlives a stop, as an orphan.
    lingering: Vec<String>,
    /// Machines whose `boot` command always exits 1 with the configured diagnostic stderr.
    boot_failures: BTreeMap<String, String>,
    faults: Vec<Fault>,
    effects: BTreeMap<String, usize>,
    commands: Vec<Vec<String>>,
    next_pid: u32,
    next_created: i64,
}

/// The fake `container` service.
pub(crate) struct FakeTools {
    state: Mutex<State>,
}

impl std::fmt::Debug for FakeTools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeTools")
    }
}

/// What the fake does with a command: answer it, hold it for ever, or lose its answer.
enum Answer {
    Now(ProcessOutput),
    Hold,
    Lost,
}

impl FakeTools {
    /// A service holding `machines`, each `(name, status)`, shaped as the recorded listing's
    /// entries.
    pub(crate) fn new(machines: &[(&str, &str)]) -> Arc<Self> {
        let listing: Vec<Value> = serde_json::from_str(
            recorded("machine-ls")["stdout"]
                .as_str()
                .expect("the recorded listing"),
        )
        .expect("a listing");
        let template = listing
            .iter()
            .find(|m| m["id"] == "int-0004")
            .cloned()
            .expect("int-0004 in the recorded listing");
        let mut state = State {
            next_pid: 4200,
            ..State::default()
        };
        for (name, status) in machines {
            let mut machine = template.clone();
            machine["id"] = json!(name);
            machine["status"] = json!(status);
            machine["default"] = json!(false);
            state.machines.insert((*name).to_owned(), machine);
            if *status == "running" {
                Self::helper(&mut state, name);
            }
        }
        Arc::new(Self {
            state: Mutex::new(state),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn helper(state: &mut State, name: &str) -> u32 {
        state.next_pid += 1;
        let pid = state.next_pid;
        state.helpers.insert(pid, name.to_owned());
        pid
    }

    /// A machine's helper outlives its next stop.
    pub(crate) fn linger(&self, name: &str) {
        self.lock().lingering.push(name.to_owned());
    }

    /// Leaves an orphaned helper holding a stopped machine's hostname.
    pub(crate) fn orphan(&self, name: &str) -> u32 {
        Self::helper(&mut self.lock(), name)
    }

    /// Forces every `boot` of `name` to exit 1 with `stderr` while leaving `name` stopped.
    pub(crate) fn fail_boot(&self, name: &str, stderr: &str) {
        self.lock()
            .boot_failures
            .insert(name.to_owned(), stderr.to_owned());
    }

    pub(crate) fn helpers_of(&self, name: &str) -> Vec<u32> {
        self.lock()
            .helpers
            .iter()
            .filter(|(_, n)| *n == name)
            .map(|(pid, _)| *pid)
            .collect()
    }

    /// How many boots or stops the service performed.
    pub(crate) fn performed(&self, action: &str) -> usize {
        self.lock().effects.get(action).copied().unwrap_or(0)
    }

    pub(crate) fn state_of(&self, name: &str) -> Option<String> {
        self.lock()
            .machines
            .get(name)
            .and_then(|m| m["status"].as_str().map(str::to_owned))
    }

    /// Every argument vector the service was asked to run.
    pub(crate) fn commands(&self) -> Vec<Vec<String>> {
        self.lock().commands.clone()
    }

    fn fault(state: &mut State, action: &str, name: Option<&str>) -> Option<FaultKind> {
        let index = state.faults.iter().position(|f| {
            f.action.as_str() == action
                && (name.is_none() || f.resource.as_deref().is_none_or(|r| Some(r) == name))
        })?;
        let fault = &mut state.faults[index];
        let kind = fault.kind.clone();
        fault.times = fault.times.saturating_sub(1);
        if fault.times == 0 {
            state.faults.remove(index);
        }
        Some(kind)
    }

    fn not_found(verb: &str, name: &str) -> ProcessOutput {
        output(
            1,
            "",
            &format!(
                "Error: failed to {verb} container machine (cause: \"notFound: \"container machine with ID {name} not found\"\")"
            ),
        )
    }

    fn set(state: &mut State, name: &str, status: &str) {
        if let Some(machine) = state.machines.get_mut(name) {
            machine["status"] = json!(status);
        }
    }

    /// Boots `name`, as `container machine run` does, unless a helper still holds its
    /// hostname.
    fn boot(state: &mut State, name: &str, effect: &str) -> ProcessOutput {
        let Some(machine) = state.machines.get(name) else {
            return Self::not_found("boot", name);
        };
        if machine["status"] == "running" {
            return output(0, "", "");
        }
        if let Some(stderr) = state.boot_failures.get(name).cloned() {
            *state.effects.entry(effect.into()).or_default() += 1;
            return output(1, "", &stderr);
        }
        if state.helpers.values().any(|n| n == name) {
            return output(
                1,
                "",
                "Error: failed to boot container machine (cause: \"invalidState: \"hostname(s) already exist\"\")",
            );
        }
        Self::set(state, name, "running");
        Self::helper(state, name);
        *state.effects.entry(effect.into()).or_default() += 1;
        output(0, "", "")
    }

    fn stop(state: &mut State, name: &str) -> ProcessOutput {
        let Some(machine) = state.machines.get(name) else {
            return Self::not_found("stop", name);
        };
        if machine["status"] == "stopped" {
            return output(0, name, "");
        }
        Self::set(state, name, "stopped");
        if let Some(i) = state.lingering.iter().position(|n| n == name) {
            state.lingering.remove(i);
        } else {
            state.helpers.retain(|_, n| n != name);
        }
        *state.effects.entry("stop".into()).or_default() += 1;
        output(0, name, "")
    }

    fn answer(&self, request: &ProcessRequest) -> Answer {
        let argv = argv(request);
        let mut state = self.lock();
        state.commands.push(argv.clone());
        let words: Vec<&str> = argv.iter().map(String::as_str).collect();
        let program = Path::new(words[0])
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let (fault, answered) = match (program, &words[1..]) {
            ("container", ["image", "inspect", _]) => {
                return Answer::Now(output(0, "{}", ""));
            }
            (
                "container",
                [
                    "machine",
                    "create",
                    "--no-boot",
                    "--name",
                    name,
                    "--home-mount",
                    "none",
                    ..,
                ],
            ) => {
                let fault = Self::fault(&mut state, "create", Some(name));
                if fault == Some(FaultKind::HangBefore) {
                    return Answer::Hold;
                }
                if state.machines.contains_key(*name) {
                    return Answer::Now(output(
                        1,
                        "",
                        &format!(
                            "Error: failed to create container machine (cause: \"alreadyExists: {name}\")"
                        ),
                    ));
                }
                state.next_created += 1;
                let ts = jiff::Timestamp::from_second(1_792_794_615 + state.next_created)
                    .expect("a timestamp")
                    .to_string();
                let mut entry = json!({
                    "id": name,
                    "status": "stopped",
                    "createdDate": ts,
                    "memory": 8_589_934_592_u64,
                    "cpus": 4,
                    "diskSize": 68_719_476_736_u64,
                    "default": false
                });
                if let Some(ip) = state
                    .machines
                    .values()
                    .find_map(|m| m.get("ipAddress").cloned())
                {
                    entry["ipAddress"] = ip;
                }
                state.machines.insert((*name).to_owned(), entry);
                *state.effects.entry("create".into()).or_default() += 1;
                (fault, output(0, name, ""))
            }
            ("container", ["machine", "set", "-n", name, setting]) => {
                if let Some(mib) = setting
                    .strip_prefix("memory=")
                    .and_then(|s| s.strip_suffix('M'))
                    .and_then(|s| s.parse::<u64>().ok())
                    && let Some(machine) = state.machines.get_mut(*name)
                {
                    machine["memory"] = json!(mib << 20);
                }
                return Answer::Now(output(0, "", ""));
            }
            ("container", ["machine", "delete", name]) => {
                let fault = Self::fault(&mut state, "delete", Some(name));
                if fault == Some(FaultKind::HangBefore) {
                    return Answer::Hold;
                }
                let deleted = if state.machines.remove(*name).is_some() {
                    state.helpers.retain(|_, n| n != *name);
                    *state.effects.entry("delete".into()).or_default() += 1;
                    output(0, name, "")
                } else {
                    Self::not_found("delete", name)
                };
                (fault, deleted)
            }
            ("container", ["machine", "ls", "--format", "json"]) => {
                if Self::fault(&mut state, "inventory", None) == Some(FaultKind::FailRead) {
                    return Answer::Now(output(
                        1,
                        "",
                        "Error: internalError: \"the container service did not answer\"",
                    ));
                }
                let listing: Vec<&Value> = state.machines.values().collect();
                return Answer::Now(output(0, &json!(listing).to_string(), ""));
            }
            (
                "script",
                [
                    "-q",
                    "/dev/null",
                    _,
                    "machine",
                    "run",
                    "-n",
                    name,
                    "-t",
                    "--",
                    _,
                ],
            ) => {
                let fault = Self::fault(&mut state, "start", Some(name));
                if fault == Some(FaultKind::HangBefore) {
                    return Answer::Hold;
                }
                (fault, Self::boot(&mut state, name, "start"))
            }
            ("container", ["machine", "run", "-n", name, "--", _]) => {
                return Answer::Now(Self::boot(&mut state, name, "probe-boot"));
            }
            ("container", ["machine", "stop", name]) => {
                let fault = Self::fault(&mut state, "stop", Some(name));
                if fault == Some(FaultKind::HangBefore) {
                    return Answer::Hold;
                }
                (fault, Self::stop(&mut state, name))
            }
            ("ps", ["-axo", "pid=,command="]) => {
                let lines: String = state
                    .helpers
                    .iter()
                    .map(|(pid, name)| {
                        format!(
                            "{pid:>6} /usr/local/libexec/container/plugins/container-runtime-linux/bin/container-runtime-linux start --root /Users/me/Library/Application Support/com.apple.container/containers/{name}-b280ca --uuid {name}-b280ca\n"
                        )
                    })
                    .collect();
                return Answer::Now(output(0, &format!("    1 /sbin/launchd\n{lines}"), ""));
            }
            ("container", ["exec", rest @ ..]) => {
                // Options in pairs, then the runtime helper, then the shell and the command.
                let mut at = 0;
                let mut seen = serde_json::Map::new();
                while let Some(flag) = rest.get(at).filter(|w| w.starts_with('-')) {
                    if *flag == "-i" {
                        seen.insert((*flag).to_owned(), json!(true));
                        at += 1;
                        continue;
                    }
                    let value = rest.get(at + 1).copied().unwrap_or_default();
                    if let Some(values) = seen
                        .entry((*flag).to_owned())
                        .or_insert_with(|| json!([]))
                        .as_array_mut()
                    {
                        values.push(json!(value));
                    }
                    at += 2;
                }
                let helper = rest.get(at).copied().unwrap_or_default();
                let live = state
                    .helpers
                    .values()
                    .any(|name| format!("{name}-b280ca") == helper);
                if !live {
                    return Answer::Now(output(1, "", "Error: notFound: \"no such container\""));
                }
                let command: Vec<&str> = rest.iter().skip(at + 4).copied().collect();
                // `sh -c 'exit N'` exits N, as the guest's shell does.
                if let ["sh", "-c", script] = command.as_slice()
                    && let Some(status) = script
                        .strip_prefix("exit ")
                        .and_then(|n| n.trim().parse::<i32>().ok())
                {
                    return Answer::Now(output(status, "", ""));
                }
                let cmd_owned: Vec<String> = command.iter().map(|s| (*s).to_owned()).collect();
                if let Some((out, err)) = sw_conformance::binary_output_reply(&cmd_owned) {
                    return Answer::Now(output_bytes(0, out.to_vec(), err.to_vec()));
                }
                if let Some(reply) =
                    sw_conformance::stdin_digest_reply(&cmd_owned, request.stdin.as_deref())
                {
                    return Answer::Now(output(0, &reply, ""));
                }
                let stdin = request
                    .stdin
                    .as_deref()
                    .map(|b| String::from_utf8_lossy(b).into_owned());
                let ran = json!({"options": seen, "helper": helper, "shell": &rest[at + 1..at + 4], "argv": command, "stdin": stdin});
                return Answer::Now(output(0, &ran.to_string(), ""));
            }
            ("kill", ["-TERM", pids @ ..]) => {
                for pid in pids {
                    if let Ok(pid) = pid.parse::<u32>() {
                        state.helpers.remove(&pid);
                    }
                }
                return Answer::Now(output(0, "", ""));
            }
            ("container", ["system", "status"]) => {
                return Answer::Now(output(
                    0,
                    recorded("system-status")["stdout"]
                        .as_str()
                        .unwrap_or_default(),
                    "",
                ));
            }
            _ => {
                return Answer::Now(output(127, "", &format!("the fake knows no {argv:?}")));
            }
        };
        match fault {
            Some(FaultKind::HangAfter) => Answer::Hold,
            Some(FaultKind::LoseAnswer) => Answer::Lost,
            _ => Answer::Now(answered),
        }
    }
}

impl ProcessRunner for FakeTools {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let program = request.program.display().to_string();
        let answer = self.answer(&request);
        Box::pin(async move {
            match answer {
                Answer::Now(output) => Ok(output),
                Answer::Lost => Err(ProcessError::Io {
                    program,
                    message: "the output pipe closed before the command answered".into(),
                }),
                Answer::Hold => std::future::pending().await,
            }
        })
    }
}

impl Faults for FakeTools {
    fn inject(&self, fault: Fault) {
        self.lock().faults.push(fault);
    }

    fn clear(&self) {
        self.lock().faults.clear();
    }

    fn effects(&self, action: &sw_compute::Action) -> Option<usize> {
        Some(self.performed(action.as_str()))
    }
}
