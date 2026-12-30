//! Subprocess launcher for `swd-harness` over a short temporary home.

mod helpers;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Stdio};
use std::time::Duration;

use sw_contract::View;
use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, build_command};
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};
use tempfile::{Builder, NamedTempFile};

use crate::cli::{CliOutput, run_binary};
use crate::wait::EventStream;

pub use self::helpers::{
    ENV_DOCKER_BUNDLE, ENV_GATES_REQUIRED, ENV_GATES_STORES, ENV_HARNESS_PROFILE, ENV_SWD_BINARY,
    ENV_SWD_HARNESS, assert_elf_stripped, install_docker_bundle, is_elf_stripped, optimised_forged,
    require_binary, short_dir, short_root,
};
use self::helpers::{copy_store, exchange_unix};

/// How long `launch` waits for `GET /v1/daemon` to answer `200 OK`.
pub const LAUNCH_WAIT: Duration = Duration::from_secs(60);
/// Default HTTP request timeout over the daemon and control sockets.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Default `saved-approvals.yaml` text written when `Options::approvals` is `None`.
pub const DEFAULT_APPROVALS: &str =
    "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n";

/// Configuration for one [`Harness`] daemon instance.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub config: String,
    pub writer: String,
    pub manual_clock: String,
    pub approvals: Option<String>,
    pub forge: String,
    pub files: BTreeMap<String, String>,
    pub executables: BTreeMap<String, String>,
    pub args: Vec<String>,
    pub restore_from: Option<PathBuf>,
    pub restore_from_export: Option<PathBuf>,
    pub docker_bundle: bool,
    pub env: Vec<(String, String)>,
}

/// One `swd-harness` process over its own short temporary home, socket, store, and log.
#[derive(Debug)]
pub struct Harness {
    pub test_name: String,
    pub home: PathBuf,
    pub state: PathBuf,
    pub socket: PathBuf,
    pub store: PathBuf,
    pub config: PathBuf,
    pub control: PathBuf,
    pub log: PathBuf,
    binary: PathBuf,
    options: Options,
    child: Option<Child>,
    stderr_file: Option<NamedTempFile>,
    exit_status: Option<ExitStatus>,
    restoring: bool,
    restoring_export: Option<PathBuf>,
    kept: bool,
    store_kept: bool,
    discarded: bool,
}

impl Harness {
    /// Starts `swd-harness`, returning `None` when `SOMEWHERE_SWD_HARNESS` is unset and
    /// `SOMEWHERE_GATES_REQUIRED` is not `1`.
    pub fn try_start(test_name: &str, options: Options) -> Option<Self> {
        Self::try_start_with_prepare(test_name, options, |_| Ok(()))
    }

    /// Starts `swd-harness`, panicking if `SOMEWHERE_SWD_HARNESS` is unset or startup fails.
    pub fn start(test_name: &str, options: Options) -> Self {
        Self::try_start(test_name, options).unwrap_or_else(|| panic!("{ENV_SWD_HARNESS} is unset"))
    }

    /// Starts `swd-harness`, running `prepare(home)` after fixture files are written and
    /// before launching the daemon.
    pub fn start_with_prepare<F>(test_name: &str, options: Options, prepare: F) -> Self
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        Self::try_start_with_prepare(test_name, options, prepare)
            .unwrap_or_else(|| panic!("{ENV_SWD_HARNESS} is unset"))
    }

    /// Optional variant of [`Self::start_with_prepare`].
    pub fn try_start_with_prepare<F>(test_name: &str, options: Options, prepare: F) -> Option<Self>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        let binary = require_binary(ENV_SWD_HARNESS)?;
        let home = short_dir("fg").unwrap_or_else(|e| panic!("{e}")).keep();
        let state = home.join(".local").join("state").join("somewhere");
        let config = home.join(".config").join("somewhere").join("forge.yaml");
        let control = home.join("harness.sock");
        let socket = state.join("sw-api.sock");
        let store = state.join("swd.db");
        let log = state.join("swd.log");
        let mut h = Self {
            test_name: test_name.to_owned(),
            home,
            state,
            socket,
            store,
            config,
            control,
            log,
            binary,
            options,
            child: None,
            stderr_file: None,
            exit_status: None,
            restoring: false,
            restoring_export: None,
            kept: false,
            store_kept: false,
            discarded: false,
        };
        if let Err(e) = h.prepare_home(prepare) {
            panic!("prepare harness home for {test_name}: {e}");
        }
        if let Err(e) = h.launch() {
            panic!("launch swd-harness for {test_name}: {e}");
        }
        Some(h)
    }

    fn prepare_home<F>(&mut self, prepare: F) -> Result<(), String>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        let cfg_dir = self
            .config
            .parent()
            .ok_or_else(|| "missing config parent".to_owned())?;
        write_atomic(&self.config, self.options.config.as_bytes(), 0o600, 0o700)
            .map_err(|e| e.to_string())?;
        let approvals = self
            .options
            .approvals
            .as_deref()
            .unwrap_or(DEFAULT_APPROVALS);
        write_atomic(
            &cfg_dir.join("saved-approvals.yaml"),
            approvals.as_bytes(),
            0o600,
            0o700,
        )
        .map_err(|e| e.to_string())?;
        if !self.options.writer.is_empty() {
            let writer_path = PathBuf::from(format!("{}.writer.json", self.config.display()));
            write_atomic(&writer_path, self.options.writer.as_bytes(), 0o600, 0o700)
                .map_err(|e| e.to_string())?;
        }
        for (rel, text) in &self.options.files {
            write_atomic(&self.home.join(rel), text.as_bytes(), 0o600, 0o700)
                .map_err(|e| e.to_string())?;
        }
        for (rel, text) in &self.options.executables {
            write_atomic(&self.home.join(rel), text.as_bytes(), 0o700, 0o700)
                .map_err(|e| e.to_string())?;
        }
        if self.options.docker_bundle {
            install_docker_bundle(&self.home)?;
        }
        prepare(&self.home)?;
        self.restoring_export = self.options.restore_from_export.clone();
        if let Some(src) = &self.options.restore_from {
            copy_store(src, &self.store)?;
            self.restoring = true;
        }
        Ok(())
    }

    fn spawn_daemon(&mut self) -> Result<(), String> {
        let mut spec = CommandSpec::new(self.binary.display().to_string()).args([
            "--foreground",
            "--socket",
            &self.socket.display().to_string(),
            "--store",
            &self.store.display().to_string(),
            "--config",
            &self.config.display().to_string(),
            "--control",
            &self.control.display().to_string(),
        ]);
        if !self.options.manual_clock.is_empty() {
            spec = spec.args(["--manual-clock", &self.options.manual_clock]);
        }
        if !self.options.forge.is_empty() {
            spec = spec.args(["--forge", &self.options.forge]);
        }
        if let Some(export) = self.restoring_export.take() {
            spec = spec.arg("--restore-from").arg(export);
        }
        if self.restoring {
            spec = spec.arg("--restore");
            self.restoring = false;
        }
        spec = spec.args(&self.options.args).env("HOME", &self.home);
        for (k, v) in &self.options.env {
            spec = spec.env(k, v);
        }
        let stderr_file = Builder::new()
            .prefix("stderr-")
            .tempfile_in(&self.home)
            .map_err(|e| format!("create stderr file: {e}"))?;
        let stderr_stdio = stderr_file
            .as_file()
            .try_clone()
            .map_err(|e| format!("clone stderr file: {e}"))?;
        let mut cmd = build_command(&spec);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_stdio));
        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.binary.display()))?;
        self.stderr_file = Some(stderr_file);
        self.exit_status = None;
        self.child = Some(child);
        Ok(())
    }

    fn launch(&mut self) -> Result<(), String> {
        self.spawn_daemon()?;
        let started = monotonic_elapsed();
        while monotonic_elapsed().saturating_sub(started) < LAUNCH_WAIT {
            if let Some(err) = self.check_exited() {
                return Err(err);
            }
            if let Ok((200, _)) = self.do_request("GET", "/v1/daemon", None) {
                return Ok(());
            }
            sleep_blocking(Duration::from_millis(20));
        }
        Err(format!(
            "swd-harness did not answer GET /v1/daemon within {LAUNCH_WAIT:?}: {}",
            self.stderr()
        ))
    }

    fn check_exited(&mut self) -> Option<String> {
        if let Some(status) = self.exit_status {
            return Some(format!("swd-harness exited ({status}): {}", self.stderr()));
        }
        let child = self.child.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                self.exit_status = Some(status);
                Some(format!("swd-harness exited ({status}): {}", self.stderr()))
            }
            Ok(None) => None,
            Err(e) => Some(format!("try_wait swd-harness: {e}")),
        }
    }

    /// Stops and restarts the daemon over the same store.
    pub fn restart(&mut self) {
        self.kill();
        if let Err(e) = self.launch() {
            panic!("restart swd-harness: {e}");
        }
    }

    /// Kills the daemon, restarts it at `clock` without connecting, and returns the first
    /// newly written log line containing `want`.
    pub fn restart_unattended(&mut self, clock: &str, want: &str) -> String {
        self.kill();
        let before = std::fs::read(&self.log).unwrap_or_default().len();
        self.options.manual_clock = clock.to_owned();
        if let Err(e) = self.spawn_daemon() {
            panic!("restart_unattended spawn: {e}");
        }
        let started = monotonic_elapsed();
        let timeout = Duration::from_secs(10);
        loop {
            let logged = std::fs::read(&self.log).unwrap_or_default();
            if logged.len() > before {
                let slice = String::from_utf8_lossy(&logged[before..]);
                for line in slice.lines() {
                    if line.contains(want) {
                        return line.to_owned();
                    }
                }
            }
            if let Some(err) = self.check_exited() {
                panic!("{err}");
            }
            if monotonic_elapsed().saturating_sub(started) >= timeout {
                let tail = logged
                    .get(before..)
                    .map(String::from_utf8_lossy)
                    .unwrap_or_default();
                panic!("the restarted daemon never logged {want:?}:\n{tail}");
            }
            sleep_blocking(Duration::from_millis(20));
        }
    }

    /// Returns the running daemon process ID, if started.
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Returns the path to the `swd-harness` executable.
    pub fn binary(&self) -> &Path {
        &self.binary
    }

    /// Returns everything the current launch has written to standard error.
    pub fn stderr(&self) -> String {
        self.stderr_file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f.path()).ok())
            .unwrap_or_default()
    }

    /// Waits up to `timeout` for the daemon process to exit, returning its exit code.
    pub fn wait(&mut self, timeout: Duration) -> Result<i32, String> {
        if let Some(status) = self.exit_status {
            return Ok(status.code().unwrap_or(-1));
        }
        let started = monotonic_elapsed();
        loop {
            let Some(child) = self.child.as_mut() else {
                return Ok(-1);
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.exit_status = Some(status);
                    return Ok(status.code().unwrap_or(-1));
                }
                Ok(None) => {}
                Err(e) => return Err(format!("wait swd-harness: {e}")),
            }
            if monotonic_elapsed().saturating_sub(started) >= timeout {
                return Err(format!("swd-harness did not exit within {timeout:?}"));
            }
            sleep_blocking(Duration::from_millis(10));
        }
    }

    /// Sends `SIGKILL` to the daemon process and waits up to 10 seconds for it to exit.
    pub fn kill(&mut self) {
        if self.exit_status.is_some() {
            return;
        }
        let Some(child) = self.child.as_mut() else {
            return;
        };
        if let Ok(Some(status)) = child.try_wait() {
            self.exit_status = Some(status);
            return;
        }
        #[cfg(unix)]
        if let Ok(raw) = i32::try_from(child.id())
            && let Some(pid) = rustix::process::Pid::from_raw(raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
        #[cfg(not(unix))]
        let _ = child.kill();
        let _ = self.wait(Duration::from_secs(10));
    }

    /// Leaves the temporary home directory on disk when dropped for post-mortem diagnosis.
    pub fn keep(&mut self) {
        self.kept = true;
    }

    /// Stops the daemon, copies its store when `SOMEWHERE_GATES_STORES` is set, and removes
    /// its temporary home immediately unless [`Self::keep`] was called.
    pub fn discard(&mut self) {
        self.kill();
        self.keep_store();
        if !self.kept && !self.discarded {
            self.discarded = true;
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    /// Copies `swd.db`, `swd.db-wal`, `swd.db-shm`, and `swd.id` into a fresh subdirectory
    /// under `SOMEWHERE_GATES_STORES` when set. Idempotent across `discard()` and `Drop`.
    pub fn keep_store(&mut self) {
        if self.store_kept {
            return;
        }
        let Some(keep) = std::env::var_os(ENV_GATES_STORES).filter(|v| !v.is_empty()) else {
            return;
        };
        if !self.store.exists() {
            return;
        }
        let sanitized = self.test_name.replace(['/', ' '], "_");
        let copy_result = Builder::new()
            .prefix(&format!("{sanitized}-"))
            .tempdir_in(&keep)
            .map_err(|e| format!("create store dir in {}: {e}", Path::new(&keep).display()))
            .and_then(|d| {
                let dir = d.keep();
                let files = [
                    (self.store.clone(), "swd.db", true),
                    (
                        PathBuf::from(format!("{}-wal", self.store.display())),
                        "swd.db-wal",
                        false,
                    ),
                    (
                        PathBuf::from(format!("{}-shm", self.store.display())),
                        "swd.db-shm",
                        false,
                    ),
                    (self.store.with_extension("id"), "swd.id", false),
                ];
                for (from, to, required) in files {
                    match std::fs::read(&from) {
                        Ok(data) => {
                            let dst = dir.join(to);
                            write_atomic(&dst, &data, 0o600, 0o700)
                                .map_err(|e| format!("write {}: {e}", dst.display()))?;
                        }
                        Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(format!("read {}: {e}", from.display())),
                    }
                }
                Ok(())
            });
        if let Err(err) = copy_result {
            let msg = format!("keep_store for {}: {err}", self.test_name);
            if std::thread::panicking() {
                eprintln!("{msg}");
            } else {
                panic!("{msg}");
            }
            return;
        }
        self.store_kept = true;
    }

    /// Runs the `swd-harness` binary once over this harness's socket, store, config, and
    /// flags while the daemon is stopped.
    pub fn run_stopped(&self, extra_args: &[&str]) -> CliOutput {
        let mut args = vec![
            "--socket".to_owned(),
            self.socket.display().to_string(),
            "--store".to_owned(),
            self.store.display().to_string(),
            "--config".to_owned(),
            self.config.display().to_string(),
        ];
        args.extend(self.options.args.iter().cloned());
        args.extend(extra_args.iter().map(|s| (*s).to_owned()));
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let env = vec![("HOME".to_owned(), self.home.display().to_string())];
        run_binary(&self.binary, None, &env, &arg_refs, None, None)
    }

    /// Performs a JSON request on the contract socket with `X-Sw-API: 1`.
    pub fn do_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(u16, Vec<u8>), String> {
        let bytes = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| e.to_string())?;
        self.do_raw(
            method,
            path,
            bytes.as_deref(),
            &[("X-Sw-API", "1"), ("Content-Type", "application/json")],
        )
    }

    /// Performs a raw HTTP/1.1 request on the contract socket sending only the supplied headers.
    pub fn do_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        headers: &[(&str, &str)],
    ) -> Result<(u16, Vec<u8>), String> {
        exchange_unix(&self.socket, method, path, body, headers, REQUEST_TIMEOUT)
    }

    /// Performs a JSON request on the private control socket without `X-Sw-API`.
    pub fn control_do(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(u16, Vec<u8>), String> {
        let bytes = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| e.to_string())?;
        exchange_unix(
            &self.control,
            method,
            path,
            bytes.as_deref(),
            &[("Content-Type", "application/json")],
            REQUEST_TIMEOUT,
        )
    }

    /// Opens an SSE event stream on the contract socket with default timeouts.
    pub fn open_stream(&self, path: &str) -> Result<EventStream, String> {
        self.open_stream_with_timeout(path, REQUEST_TIMEOUT, Duration::from_secs(30))
    }

    /// Opens an SSE event stream on the contract socket with explicit connect and idle limits.
    pub fn open_stream_with_timeout(
        &self,
        path: &str,
        timeout: Duration,
        idle: Duration,
    ) -> Result<EventStream, String> {
        EventStream::open(&self.socket, path, timeout, idle)
    }

    /// Fetches and decodes `GET /v1/daemon` as [`sw_contract::View`].
    pub fn daemon(&self) -> View {
        let (status, data) = self
            .do_request("GET", "/v1/daemon", None)
            .unwrap_or_else(|e| panic!("GET /v1/daemon: {e}"));
        if status != 200 {
            panic!(
                "GET /v1/daemon: {status} {}",
                String::from_utf8_lossy(&data)
            );
        }
        serde_json::from_slice(&data).unwrap_or_else(|e| {
            panic!(
                "the daemon View does not decode: {e}\n{}",
                String::from_utf8_lossy(&data)
            )
        })
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.kill();
        self.keep_store();
        if !self.kept && !self.discarded {
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }
}
