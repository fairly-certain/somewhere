//! `exec.warm` in the workspace worker: steps run in order by argument vector, with the
//! worker's toolchain `PATH` (built once when the worker starts) instead of a login shell.
//! Each step runs in its own process group, killed on timeout, on cancel and when the worker
//! ends; its output is captured up to a bound and drained for two seconds after it exits.

use crate::fsys;
use crate::path_guard::{self, Root};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use sw_guest_protocol::v2::MAX_MESSAGE;
use sw_guest_protocol::wire::exec_warm::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT_MS, MAX_OUTPUT_BYTES_CAP,
};
use sw_guest_protocol::wire::{ExecRequest, ExecResponse, Problem, Step, StepResult};

const DRAIN: Duration = Duration::from_secs(2);
/// Coyote-time grace window after `SIGTERM` before escalating to `SIGKILL`.
pub(crate) const TERM_GRACE: Duration = Duration::from_secs(1);
/// The encoded steps of one reply fit in this, leaving room for the response's own members.
const REPLY_BUDGET: usize = MAX_MESSAGE - (4 << 10);

/// The worker's login defaults: resolved once when the worker starts.
#[derive(Debug, Clone)]
pub(crate) struct Login {
    pub(crate) home: String,
    pub(crate) user: String,
    pub(crate) path: String,
    pub(crate) rg: Option<String>,
}

impl Login {
    pub(crate) fn for_home(home: String, user: String) -> Self {
        let path = crate::command::default_toolchain_path(&home);
        let rg = crate::fs_search::find_rg(&path);
        Self {
            home,
            user,
            path,
            rg,
        }
    }
}

/// Captured output and whether it was cut.
type Output = (Vec<u8>, bool);

/// A count that threads raise and another waits on, with an optional limit on the wait.
#[derive(Debug, Default)]
pub(crate) struct Latch {
    count: Mutex<usize>,
    changed: Condvar,
}

impl Latch {
    pub(crate) fn raise(&self) {
        *self.count.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.changed.notify_all();
    }

    /// Waits until the count reaches `target` or `limit` passes; whether it reached it.
    pub(crate) fn wait(&self, target: usize, limit: Option<Duration>) -> bool {
        let count = self.count.lock().unwrap_or_else(|e| e.into_inner());
        let below = |count: &mut usize| *count < target;
        let count = match limit {
            None => self
                .changed
                .wait_while(count, below)
                .unwrap_or_else(|e| e.into_inner()),
            Some(limit) => {
                self.changed
                    .wait_timeout_while(count, limit, below)
                    .unwrap_or_else(|e| e.into_inner())
                    .0
            }
        };
        *count >= target
    }
}

#[derive(Debug, Default)]
struct WatchState {
    exited: bool,
    cancelled: bool,
}

#[derive(Debug, Default)]
struct Watch {
    state: Mutex<WatchState>,
    changed: Condvar,
}

impl Watch {
    fn mark_exited(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).exited = true;
        self.changed.notify_all();
    }

    fn mark_cancelled(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancelled = true;
        self.changed.notify_all();
    }

    fn wait_exited_or_cancelled(&self, limit: Duration) -> (bool, bool) {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (state, _) = self
            .changed
            .wait_timeout_while(state, limit, |s| !s.exited && !s.cancelled)
            .unwrap_or_else(|e| e.into_inner());
        (state.exited, state.cancelled)
    }

    fn wait_exited(&self, limit: Option<Duration>) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = match limit {
            None => self
                .changed
                .wait_while(state, |s| !s.exited)
                .unwrap_or_else(|e| e.into_inner()),
            Some(limit) => {
                self.changed
                    .wait_timeout_while(state, limit, |s| !s.exited)
                    .unwrap_or_else(|e| e.into_inner())
                    .0
            }
        };
        state.exited
    }
}

/// A call's cancellation: stops later steps and signals the running one (`SIGTERM` first, then
/// `SIGKILL` after [`TERM_GRACE`] from the step's runner). The worker cancels every call still
/// running when its socket closes.
#[derive(Debug, Default)]
pub(crate) struct Cancel {
    cancelled: AtomicBool,
    active: Mutex<Option<(libc::pid_t, Arc<Watch>)>>,
}

impl Cancel {
    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let active = self
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some((group, watch)) = active {
            fsys::kill_group(group, libc::SIGTERM);
            watch.mark_cancelled();
        }
    }

    pub(crate) fn force_kill(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let active = self
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some((group, watch)) = active {
            fsys::kill_group(group, libc::SIGKILL);
            watch.mark_cancelled();
        }
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn failed(argv: &[String], code: &str, message: String) -> StepResult {
    StepResult {
        argv: argv.to_vec(),
        exit_code: -1,
        error: Some(path_guard::problem(code, message)),
        ..StepResult::default()
    }
}

pub(crate) fn handle(
    login: &Login,
    request: &ExecRequest,
    cancel: &Cancel,
) -> Result<ExecResponse, Problem> {
    handle_with_grace(login, request, cancel, TERM_GRACE)
}

fn handle_with_grace(
    login: &Login,
    request: &ExecRequest,
    cancel: &Cancel,
    term_grace: Duration,
) -> Result<ExecResponse, Problem> {
    let root = path_guard::open_root(&login.home, &request.root)?;
    let start = crate::sys::monotonic_now();
    let stop_on_error = request.stop_on_error.unwrap_or(true);
    let mut response = ExecResponse {
        ok: true,
        ..ExecResponse::default()
    };
    let mut used = 0;
    for step in &request.steps {
        let mut result = if cancel.cancelled() {
            failed(&step.argv, "cancelled", "the call was cancelled".into())
        } else {
            run_step_with_grace(
                login,
                &root,
                request,
                step,
                cancel,
                REPLY_BUDGET - used,
                term_grace,
            )
        };
        let fits = fit(&mut result, REPLY_BUDGET - used);
        used += result.encode().len() + 1;
        let passed = fits && !result.timed_out && result.exit_code == 0 && result.error.is_none();
        response.ok &= passed;
        response.steps.push(result);
        if !fits || (!passed && (stop_on_error || cancel.cancelled())) {
            break;
        }
    }
    response.ok &= response.steps.len() == request.steps.len();
    response.duration_ms = elapsed_ms(start);
    Ok(response)
}

/// Cuts a step's output until its encoding fits `room` bytes. A step that cannot fit even
/// without output loses its argv too and says why; false then, and no later step runs.
fn fit(result: &mut StepResult, room: usize) -> bool {
    let cut = |text: &mut String| {
        let mut end = text.len() / 2;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    };
    while result.encode().len() + 1 > room {
        if result.stdout.is_empty() && result.stderr.is_empty() {
            result.argv.clear();
            result.error = Some(path_guard::problem(
                "reply_too_large",
                "the steps' output fills the reply; later steps did not run",
            ));
            return result.encode().len() < room;
        }
        if result.stdout.len() >= result.stderr.len() {
            cut(&mut result.stdout);
            result.stdout_truncated = true;
        } else {
            cut(&mut result.stderr);
            result.stderr_truncated = true;
        }
    }
    true
}

fn environment(
    login: &Login,
    pwd: &str,
    request: &ExecRequest,
    step: &Step,
) -> Result<BTreeMap<String, String>, String> {
    let mut env = crate::command::login_defaults(&login.home, &login.user, &login.path);
    env.insert("PWD".to_owned(), pwd.to_owned());
    let mut explicit_path = false;
    for (key, value) in request.env.iter().chain(&step.env) {
        if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
            return Err(format!("invalid environment entry {key:?}"));
        }
        if key == "PATH" {
            explicit_path = true;
        }
        env.insert(key.clone(), value.clone());
    }
    let minimal = crate::command::minimal_path(&login.home);
    if crate::command::is_clean_env(&env) {
        if !explicit_path {
            env.insert("PATH".to_owned(), minimal);
        }
    } else if explicit_path && env.get("PATH").is_some_and(|p| p == &minimal) {
        env.insert("PATH".to_owned(), login.path.clone());
    }
    Ok(env)
}

/// Reads `source` to its end, keeping the first `limit` bytes.
fn capture(mut source: impl Read, limit: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::new();
    let mut buffer = [0u8; 16 << 10];
    let mut truncated = false;
    while let Ok(n @ 1..) = source.read(&mut buffer) {
        let room = limit.saturating_sub(kept.len());
        kept.extend_from_slice(&buffer[..n.min(room)]);
        truncated |= n > room;
    }
    (kept, truncated)
}

fn run_step_with_grace(
    login: &Login,
    root: &Root,
    request: &ExecRequest,
    step: &Step,
    cancel: &Cancel,
    room: usize,
    term_grace: Duration,
) -> StepResult {
    let start = crate::sys::monotonic_now();
    let argv = &step.argv;
    let (dir, pwd) = match step.directory.as_deref().filter(|d| !d.is_empty()) {
        None => match root.fd().try_clone() {
            Ok(fd) => (fd, root.display.clone()),
            Err(e) => return failed(argv, "io", e.to_string()),
        },
        Some(sub) => match root.open_dir(sub) {
            Ok((fd, canonical)) => (
                fd,
                format!("{}/{canonical}", root.display.trim_end_matches('/')),
            ),
            Err(problem) => return failed(argv, &problem.code, problem.message),
        },
    };
    let env = match environment(login, &pwd, request, step) {
        Ok(env) => env,
        Err(message) => return failed(argv, "invalid_env", message),
    };
    let limit = request
        .max_output_bytes
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES)
        .min(MAX_OUTPUT_BYTES_CAP)
        .min(room as u64) as usize;
    let timeout = Duration::from_millis(
        step.timeout_ms
            .or(request.timeout_ms)
            .unwrap_or(DEFAULT_TIMEOUT_MS),
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(process): a warm step, killed by group on timeout"
    )]
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .current_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
        .env_clear()
        .envs(&env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    // Held across the spawn, so a cancel either sees the group or comes after the check.
    let mut guard = cancel.active.lock().unwrap_or_else(|e| e.into_inner());
    if cancel.cancelled() {
        return failed(argv, "cancelled", "the call was cancelled".into());
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return failed(argv, "spawn_failed", format!("{}: {e}", argv[0])),
    };
    drop(command);
    drop(dir);
    let group = child.id() as libc::pid_t;
    let watch = Arc::new(Watch::default());
    *guard = Some((group, Arc::clone(&watch)));
    drop(guard);
    // Each reader fills its slot and raises `drained`; the waiter marks `watch` exited.
    let drained = Arc::new(Latch::default());
    let slots = [
        Arc::new(Mutex::new(Output::default())),
        Arc::new(Mutex::new(Output::default())),
    ];
    let sources: [Option<Box<dyn Read + Send>>; 2] = [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    ];
    for (source, slot) in sources.into_iter().zip(&slots) {
        let (slot, drained) = (Arc::clone(slot), Arc::clone(&drained));
        #[expect(
            clippy::disallowed_methods,
            reason = "debt(spawn): an output reader, bounded by the drain below"
        )]
        std::thread::spawn(move || {
            if let Some(source) = source {
                let output = capture(source, limit);
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = output;
            }
            drained.raise();
        });
    }
    let timed_out = std::thread::scope(|scope| {
        let watch_exit = Arc::clone(&watch);
        scope.spawn(move || {
            let _ = fsys::await_exit(group);
            watch_exit.mark_exited();
        });
        let (exited, cancelled) = watch.wait_exited_or_cancelled(timeout);
        if exited {
            return false;
        }
        let timed_out = if cancelled {
            false
        } else {
            let timed_out = !cancel.cancelled();
            fsys::kill_group(group, libc::SIGTERM);
            timed_out
        };
        if !watch.wait_exited(Some(term_grace)) {
            fsys::kill_group(group, libc::SIGKILL);
            watch.wait_exited(None);
        }
        timed_out
    });
    if !drained.wait(2, Some(DRAIN)) {
        // A descendant still holds the output: end the group and take what came. The leader is
        // still unreaped, so the group ID cannot have been reused.
        fsys::kill_group(group, libc::SIGKILL);
        drained.wait(2, Some(Duration::from_secs(1)));
    }
    // Only now, with every kill of the group done, is the leader reaped.
    *cancel.active.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let status = child.wait();
    let take =
        |slot: &Mutex<Output>| std::mem::take(&mut *slot.lock().unwrap_or_else(|e| e.into_inner()));
    let ((stdout, stdout_truncated), (stderr, stderr_truncated)) =
        (take(&slots[0]), take(&slots[1]));
    let exit_code = match status {
        Ok(status) => status
            .code()
            .map(i64::from)
            .or_else(|| status.signal().map(|s| 128 + i64::from(s)))
            .unwrap_or(-1),
        Err(_) => -1,
    };
    StepResult {
        argv: argv.clone(),
        exit_code,
        timed_out,
        duration_ms: elapsed_ms(start),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        stdout_truncated,
        stderr_truncated,
        error: cancel
            .cancelled()
            .then(|| path_guard::problem("cancelled", "the call was cancelled")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_guest_protocol::wire::Wire;

    fn login() -> Login {
        Login {
            home: std::env::temp_dir().to_str().unwrap().into(),
            user: "tester".into(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            rg: None,
        }
    }

    fn step(argv: &[&str]) -> Step {
        Step {
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
            ..Step::default()
        }
    }

    #[test]
    fn steps_run_in_order_and_stop_on_error() {
        let request = ExecRequest {
            root: String::new(),
            steps: vec![
                step(&["sh", "-c", "echo out; echo err >&2; echo \"$PWD $FOO\""]),
                step(&["sh", "-c", "exit 3"]),
                step(&["true"]),
            ],
            env: BTreeMap::from([("FOO".into(), "bar".into())]),
            ..ExecRequest::default()
        };
        let response = handle(&login(), &request, &Cancel::default()).unwrap();
        assert!(!response.ok);
        assert_eq!(response.steps.len(), 2);
        let home = path_guard::open_root(&login().home, "").unwrap().display;
        assert_eq!(response.steps[0].stdout, format!("out\n{home} bar\n"));
        assert_eq!(response.steps[0].stderr, "err\n");
        assert_eq!(response.steps[1].exit_code, 3);
        let keep_going = ExecRequest {
            stop_on_error: Some(false),
            ..request
        };
        let response = handle(&login(), &keep_going, &Cancel::default()).unwrap();
        assert_eq!(response.steps.len(), 3);
    }

    #[test]
    fn output_is_bounded_and_timeouts_kill_the_group() {
        let request = ExecRequest {
            root: String::new(),
            steps: vec![
                step(&["sh", "-c", "head -c 100000 /dev/zero"]),
                Step {
                    timeout_ms: Some(200),
                    ..step(&["sh", "-c", "sleep 30 & sleep 30"])
                },
            ],
            max_output_bytes: Some(1000),
            stop_on_error: Some(false),
            ..ExecRequest::default()
        };
        let response = handle(&login(), &request, &Cancel::default()).unwrap();
        let big = &response.steps[0];
        assert_eq!(
            (big.stdout.len(), big.stdout_truncated, big.exit_code),
            (1000, true, 0)
        );
        let slow = &response.steps[1];
        assert!(slow.timed_out);
        assert_eq!(slow.exit_code, 128 + libc::SIGTERM as i64);
        assert!(slow.duration_ms < 10_000, "{}", slow.duration_ms);
    }

    #[test]
    fn sigterm_grace_lets_handlers_flush_and_escalates_to_sigkill_for_stubborn_processes() {
        let base = std::env::temp_dir().join(format!("forge-exec-grace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let flushed_marker = base.join("flushed");
        let ready_fifo = base.join("ready");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&ready_fifo)
                .status()
                .unwrap()
                .success()
        );

        let login = Login {
            home: base.to_str().unwrap().into(),
            user: "tester".into(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            rg: None,
        };

        // 1. On timeout, a SIGTERM-handling process gets a grace window to flush output & exit.
        let trap_timeout = ExecRequest {
            root: String::new(),
            steps: vec![Step {
                timeout_ms: Some(150),
                ..step(&[
                    "sh",
                    "-c",
                    &format!(
                        "trap 'printf flushed; printf ok > {}; exit 0' TERM; sleep 30 & wait $!",
                        flushed_marker.display()
                    ),
                ])
            }],
            ..ExecRequest::default()
        };
        let resp = handle_with_grace(
            &login,
            &trap_timeout,
            &Cancel::default(),
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(!resp.ok, "timed-out step must not report ok");
        assert!(resp.steps[0].timed_out);
        assert_eq!(resp.steps[0].exit_code, 0);
        assert_eq!(resp.steps[0].stdout, "flushed");
        assert_eq!(
            std::fs::read_to_string(&flushed_marker).unwrap_or_default(),
            "ok"
        );

        // 2. On cancel, a SIGTERM-handling process flushes and exits cleanly before SIGKILL.
        let cancel_marker = base.join("cancelled-flush");
        let cancel = Arc::new(Cancel::default());
        let cancel_trigger = Arc::clone(&cancel);
        let fifo_reader = ready_fifo.clone();
        let trigger = std::thread::spawn(move || {
            // Wait until the shell has installed its SIGTERM trap and signalled readiness.
            let _ = std::fs::read(&fifo_reader);
            cancel_trigger.cancel();
        });
        let trap_cancel = ExecRequest {
            root: String::new(),
            steps: vec![step(&[
                "sh",
                "-c",
                &format!(
                    "trap 'printf clean-cancel > {}; exit 0' TERM; printf ready > {}; sleep 30 & wait $!",
                    cancel_marker.display(),
                    ready_fifo.display()
                ),
            ])],
            ..ExecRequest::default()
        };
        let cancel_resp =
            handle_with_grace(&login, &trap_cancel, &cancel, Duration::from_secs(2)).unwrap();
        trigger.join().unwrap();
        assert_eq!(cancel_resp.steps[0].exit_code, 0);
        assert_eq!(
            cancel_resp.steps[0].error.as_ref().map(|e| e.code.as_str()),
            Some("cancelled")
        );
        assert_eq!(
            std::fs::read_to_string(&cancel_marker).unwrap_or_default(),
            "clean-cancel"
        );

        // 3. A process that ignores SIGTERM is escalated to SIGKILL after the grace window.
        let stubborn = ExecRequest {
            root: String::new(),
            steps: vec![Step {
                timeout_ms: Some(100),
                ..step(&["sh", "-c", "trap '' TERM; sleep 30"])
            }],
            ..ExecRequest::default()
        };
        let stubborn_resp = handle_with_grace(
            &login,
            &stubborn,
            &Cancel::default(),
            Duration::from_millis(150),
        )
        .unwrap();
        assert!(stubborn_resp.steps[0].timed_out);
        assert_eq!(stubborn_resp.steps[0].exit_code, 128 + libc::SIGKILL as i64);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_descendant_holding_the_output_is_killed_through_the_unreaped_leader() {
        let request = ExecRequest {
            root: String::new(),
            steps: vec![step(&["sh", "-c", "sleep 30 & echo $!"])],
            ..ExecRequest::default()
        };
        let response = handle(&login(), &request, &Cancel::default()).unwrap();
        let pid: libc::pid_t = response.steps[0].stdout.trim().parse().unwrap();
        // The drain's group kill reached the background sleep: it is soon gone or a zombie,
        // long before its own 30 seconds. A kill is delivered asynchronously, so poll.
        // Once seen dead it stays dead: its number may already belong to another process.
        let dead = || match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat
                .rsplit(')')
                .next()
                .is_some_and(|state| state.trim_start().starts_with('Z')),
            Err(e) => {
                e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
            }
        };
        let killed = (0..500).any(|_| {
            dead() || {
                // ast-grep-ignore: no-real-time-in-tests -- ok(time): waits for a real kill to land
                std::thread::sleep(Duration::from_millis(10));
                false
            }
        });
        assert!(killed, "{pid} outlived the step");
    }

    #[test]
    fn many_steps_share_one_reply_budget() {
        // 32 steps of 1 MiB of control bytes, each escaped to six bytes, would be 192 MiB.
        let request = ExecRequest {
            root: String::new(),
            steps: (0..32)
                .map(|_| step(&["sh", "-c", "head -c 1048576 /dev/zero | tr '\\0' '\\1'"]))
                .collect(),
            max_output_bytes: Some(1 << 20),
            ..ExecRequest::default()
        };
        let response = handle(&login(), &request, &Cancel::default()).unwrap();
        let size = response.encode().len();
        assert!(size <= MAX_MESSAGE, "{size}");
        assert!(!response.ok);
        let last = response.steps.last().unwrap();
        assert!(
            last.stdout_truncated || last.error.is_some(),
            "{:?}",
            last.error
        );
        let mut result = StepResult {
            argv: vec!["x".repeat(1000)],
            ..StepResult::default()
        };
        assert!(!fit(&mut result, 100));
        assert_eq!(result.error.unwrap().code, "reply_too_large");
    }

    #[test]
    fn missing_programs_and_bad_directories_fail_the_step() {
        let request = ExecRequest {
            root: String::new(),
            steps: vec![step(&["forge-no-such-program"])],
            ..ExecRequest::default()
        };
        let response = handle(&login(), &request, &Cancel::default()).unwrap();
        assert_eq!(
            response.steps[0].error.as_ref().unwrap().code,
            "spawn_failed"
        );
        let escape = ExecRequest {
            steps: vec![Step {
                directory: Some("../etc".into()),
                ..step(&["true"])
            }],
            ..request
        };
        let response = handle(&login(), &escape, &Cancel::default()).unwrap();
        assert_eq!(
            response.steps[0].error.as_ref().unwrap().code,
            "escape_refused"
        );
    }

    #[test]
    fn warm_login_caches_toolchain_path_once_without_sourcing_rc_files() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("forge-exec-warm-tc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dirs = [
            (".local/bin", "fake-local", "local-ok"),
            (".local/share/mise/shims", "fake-mise", "mise-ok"),
            (".nvm/versions/node/v22.5.0/bin", "fake-node", "node-ok"),
            (
                ".sdkman/candidates/java/current/bin",
                "fake-java",
                "java-ok",
            ),
        ];
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        let write_file = |path: &std::path::Path, content: &str| {
            std::fs::write(path, content).unwrap();
        };
        for (rel, name, tag) in dirs {
            let dir = base.join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            let bin = dir.join(name);
            write_file(&bin, &format!("#!/bin/sh\necho {tag}\n"));
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // Poison .bashrc and .profile: warm exec must never source login shell profiles.
        let sentinel = base.join("rc-sourced");
        for rc in [".bashrc", ".profile", ".bash_profile"] {
            write_file(
                &base.join(rc),
                &format!("touch {}\nexit 99\n", sentinel.display()),
            );
        }
        std::fs::create_dir_all(base.join("sub")).unwrap();

        let home = base.to_str().unwrap().to_owned();
        let login = Login::for_home(home.clone(), "tester".into());

        // Creating a new toolchain dir AFTER Login::for_home must not appear in cached PATH.
        let late_dir = base.join(".cargo/bin");
        std::fs::create_dir_all(&late_dir).unwrap();
        assert!(!login.path.contains(late_dir.to_str().unwrap()));

        // Multi-step execution invokes shims from all cached toolchain dirs cleanly.
        let request = ExecRequest {
            root: String::new(),
            steps: vec![
                step(&["fake-local"]),
                step(&["fake-mise"]),
                step(&["fake-node"]),
                step(&["fake-java"]),
                Step {
                    directory: Some("sub".into()),
                    env: BTreeMap::from([("STEP_TAG".into(), "five".into())]),
                    ..step(&["sh", "-c", "printf '%s|%s' \"$PWD\" \"$STEP_TAG\""])
                },
            ],
            ..ExecRequest::default()
        };
        let response = handle(&login, &request, &Cancel::default()).unwrap();
        assert!(response.ok, "{response:?}");
        assert_eq!(response.steps.len(), 5);
        assert_eq!(response.steps[0].stdout, "local-ok\n");
        assert_eq!(response.steps[1].stdout, "mise-ok\n");
        assert_eq!(response.steps[2].stdout, "node-ok\n");
        assert_eq!(response.steps[3].stdout, "java-ok\n");
        let sub_canonical = path_guard::open_root(&home, "sub").unwrap().display;
        assert_eq!(response.steps[4].stdout, format!("{sub_canonical}|five"));
        assert!(!sentinel.exists(), "rc file must never be sourced");

        // SOMEWHERE_CLEAN_ENV=1 drops cached toolchain shims to minimal PATH without touching login.
        let clean = ExecRequest {
            root: String::new(),
            env: BTreeMap::from([("SOMEWHERE_CLEAN_ENV".into(), "1".into())]),
            steps: vec![
                step(&["sh", "-c", "printf '%s' \"$PATH\""]),
                Step {
                    env: BTreeMap::from([("SOMEWHERE_CLEAN_ENV".into(), "0".into())]),
                    ..step(&["fake-mise"])
                },
                Step {
                    env: BTreeMap::from([("PATH".into(), "/custom/bin:/bin".into())]),
                    ..step(&["sh", "-c", "printf '%s' \"$PATH\""])
                },
            ],
            ..ExecRequest::default()
        };
        let clean_resp = handle(&login, &clean, &Cancel::default()).unwrap();
        assert!(clean_resp.ok, "{clean_resp:?}");
        assert_eq!(
            clean_resp.steps[0].stdout,
            crate::command::minimal_path(&home)
        );
        assert_eq!(clean_resp.steps[1].stdout, "mise-ok\n");
        assert_eq!(clean_resp.steps[2].stdout, "/custom/bin:/bin");

        // Under SOMEWHERE_CLEAN_ENV=true, toolchain shims outside minimal PATH are not found.
        let missing_shim = ExecRequest {
            root: String::new(),
            env: BTreeMap::from([("SOMEWHERE_CLEAN_ENV".into(), "true".into())]),
            steps: vec![step(&["fake-mise"])],
            ..ExecRequest::default()
        };
        let missing_resp = handle(&login, &missing_shim, &Cancel::default()).unwrap();
        assert!(!missing_resp.ok);
        assert_eq!(
            missing_resp.steps[0].error.as_ref().unwrap().code,
            "spawn_failed"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
