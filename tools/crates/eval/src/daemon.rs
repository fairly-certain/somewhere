//! Scratch `swd-harness` subprocess supervision and local API helpers.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use sw_client_core::http;
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use sw_tools_core::fs::{flock_exclusive, flock_unlock, open_append_file, open_lock_file};
use sw_tools_core::process::{CommandSpec, build_command, kill_group};
use sw_tools_core::time::{monotonic_elapsed, now_utc, sleep_blocking};

use crate::EvalError;
use crate::task::World;
use crate::world::world_files;

/// Environment variable naming the `swd-harness` binary when `--harness` is omitted.
pub const HARNESS_ENV: &str = "SOMEWHERE_SWD_HARNESS";
/// Scratch directory prefix under the temp directory.
pub const SCRATCH_PREFIX: &str = "forge-eval-";
/// Owner lock filename inside each scratch parent.
pub const OWNER_FILE: &str = "owner.lock";
/// Ceiling policy name granted to eval agent runs.
pub const CEILING_NAME: &str = "eval";

/// Eval ceiling policy layer granting actions allowed by the default layer and approvals.
pub const CEILING_LAYER: &str = "layer: ceiling\nversion: 1\nstatements:\n  - id: eval-run\n    when: { action: \"*\" }\n    effect: allow\n";

/// Saved approvals permitting eval agents to write machines and users to grant runs.
pub const SAVED_APPROVALS: &str = "- {principal: \"agent:forge-eval/*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n- {principal: \"*@*\", action: \"kernel.delegation.grant.*\", resources: [\"*\"], scope: user}\n";

/// Holds an exclusive advisory flock on a file until dropped.
#[derive(Debug)]
pub struct LockGuard {
    file: File,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = flock_unlock(&self.file);
    }
}

/// Acquires an exclusive non-blocking lock on `path` using `O_CREAT | O_RDWR | O_CLOEXEC`
/// so two initial callers never lock different inodes.
pub fn acquire_lock(path: &Path) -> Result<LockGuard, EvalError> {
    let mut file = open_lock_file(path, 0o600, 0o700)?;
    if !flock_exclusive(&file, true)? {
        let mut holder = Vec::new();
        let _ = file.seek(SeekFrom::Start(0));
        let _ = std::io::Read::by_ref(&mut file)
            .take(512)
            .read_to_end(&mut holder);
        let text = String::from_utf8_lossy(&holder).trim().to_owned();
        let msg = if text.is_empty() {
            format!("{} is held by another process", path.display())
        } else {
            format!("{} is held by another process: {text}", path.display())
        };
        return Err(EvalError::Message(msg));
    }
    file.set_len(0)
        .map_err(|e| EvalError::Message(format!("truncate lock {}: {e}", path.display())))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| EvalError::Message(format!("seek lock {}: {e}", path.display())))?;
    let args: Vec<String> = std::env::args().collect();
    let holder = format!(
        "pid {} since {}: {}\n",
        std::process::id(),
        now_utc(),
        args.join(" ")
    );
    file.write_all(holder.as_bytes())
        .map_err(|e| EvalError::Message(format!("write lock {}: {e}", path.display())))?;
    let _ = file.flush();
    Ok(LockGuard { file })
}

/// Parent temporary directory owning all scratch daemons for one `sw-eval run`.
#[derive(Debug)]
pub struct ScratchRoot {
    /// Directory path under `std::env::temp_dir()`.
    pub dir: PathBuf,
    _owner: LockGuard,
    next: AtomicU64,
}

impl ScratchRoot {
    /// Creates a new uniquely named locked scratch parent directory.
    pub fn new() -> Result<Self, EvalError> {
        let pid = std::process::id();
        let base_rand = now_utc().as_millisecond().rem_euclid(1_000_000);
        let tmp = std::env::temp_dir();
        let mut dir = PathBuf::new();
        for attempt in 0u64..100 {
            let candidate = tmp.join(format!("{SCRATCH_PREFIX}{pid}-{}-{}", base_rand, attempt));
            match std::fs::create_dir(&candidate) {
                Ok(()) => {
                    dir = candidate;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(EvalError::Message(format!(
                        "create {}: {e}",
                        candidate.display()
                    )));
                }
            }
        }
        if dir.as_os_str().is_empty() {
            return Err(EvalError::Message(
                "could not create unique scratch root".to_owned(),
            ));
        }
        let owner = match acquire_lock(&dir.join(OWNER_FILE)) {
            Ok(guard) => guard,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        Ok(Self {
            dir,
            _owner: owner,
            next: AtomicU64::new(1),
        })
    }

    fn next_dir(&self) -> PathBuf {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.dir.join(format!("t{id}"))
    }
}

impl Drop for ScratchRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug)]
struct SupervisorInner {
    child: Option<Child>,
    stopping: bool,
    paused: bool,
    epochs: usize,
    failed: Option<String>,
}

#[derive(Debug)]
struct SupervisorState {
    binary: PathBuf,
    dir: PathBuf,
    socket: PathBuf,
    store: PathBuf,
    config: PathBuf,
    control: PathBuf,
    stderr_path: PathBuf,
    cancel: Option<Arc<AtomicBool>>,
    inner: Mutex<SupervisorInner>,
}

impl SupervisorState {
    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn spawn_child(&self) -> Result<Child, EvalError> {
        let stderr_stdio = open_append_file(&self.stderr_path, 0o600, 0o700)
            .map_or_else(|_| Stdio::null(), Stdio::from);
        let spec = CommandSpec::new(self.binary.to_string_lossy().into_owned())
            .args([
                "--foreground",
                "--socket",
                &self.socket.to_string_lossy(),
                "--store",
                &self.store.to_string_lossy(),
                "--config",
                &self.config.to_string_lossy(),
                "--control",
                &self.control.to_string_lossy(),
            ])
            .env("HOME", self.dir.as_os_str());
        let mut cmd = build_command(&spec);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr_stdio);
        cmd.spawn()
            .map_err(|e| EvalError::Message(format!("start {}: {e}", self.binary.display())))
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, SupervisorInner> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Checks whether the active daemon exited unexpectedly and restarts it on the same store.
    fn supervise_step(&self) {
        let mut inner = self.lock_inner();
        if inner.stopping || inner.paused || self.is_cancelled() {
            return;
        }
        let exited = match inner.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(Some(_))),
            None => false,
        };
        if !exited {
            return;
        }
        inner.child = None;
        match self.spawn_child() {
            Ok(new_child) => {
                inner.child = Some(new_child);
                inner.epochs += 1;
            }
            Err(e) => {
                if !inner.stopping {
                    inner.failed = Some(format!(
                        "the harness did not start again after its kill: {e}"
                    ));
                }
            }
        }
    }

    fn stop(&self) {
        let child = {
            let mut inner = self.lock_inner();
            inner.stopping = true;
            inner.child.take()
        };
        if let Some(mut c) = child {
            kill_group(&mut c, Duration::from_secs(5));
        }
    }

    fn stderr_tail(&self) -> String {
        let Ok(bytes) = std::fs::read(&self.stderr_path) else {
            return String::new();
        };
        let start = bytes.len().saturating_sub(1024);
        String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
    }
}

/// One scratch `swd-harness` instance over a private home directory.
#[derive(Debug)]
pub struct Scratch {
    dir: PathBuf,
    state: PathBuf,
    /// Path to the daemon's local API Unix socket.
    pub socket: PathBuf,
    /// Private home directory passed to model hooks and `sw` CLI.
    pub hook_home: PathBuf,
    pub(crate) world: World,
    /// Run directories executed earlier on this store.
    pub earlier: Vec<PathBuf>,
    sup: Arc<SupervisorState>,
}

impl Scratch {
    /// Writes world configuration and creates a scratch daemon directory inside `root`.
    pub fn new(root: &ScratchRoot, binary: &Path, world: &World) -> Result<Self, EvalError> {
        let dir = root.next_dir();
        let state = dir.join(".local/state/somewhere");
        let config_dir = dir.join(".config/somewhere");
        let config = config_dir.join("sw.yaml");
        let socket = dir.join("sw-api.sock");
        let store = state.join("swd.db");
        let control = dir.join("harness.sock");
        let hook_home = dir.join("hook");
        let stderr_path = dir.join("harness.stderr");
        ensure_dir(&state, 0o700)?;
        ensure_dir(&config_dir.join("ceilings"), 0o700)?;
        ensure_dir(&dir.join("intents"), 0o700)?;
        ensure_dir(&hook_home.join(".local/state/somewhere"), 0o700)?;

        let (instance_yaml, world_json) = world_files(world)?;
        write_atomic(&config, instance_yaml.as_bytes(), 0o600, 0o700)?;
        write_atomic(
            &config_dir.join("harness-world.json"),
            world_json.as_bytes(),
            0o600,
            0o700,
        )?;
        write_atomic(
            &config_dir.join("ceilings/eval.yaml"),
            CEILING_LAYER.as_bytes(),
            0o600,
            0o700,
        )?;
        write_atomic(
            &config_dir.join("saved-approvals.yaml"),
            SAVED_APPROVALS.as_bytes(),
            0o600,
            0o700,
        )?;

        #[cfg(unix)]
        {
            let link = hook_home.join(".local/state/somewhere/sw-api.sock");
            if !link.exists() {
                let _ = std::os::unix::fs::symlink(&socket, &link);
            }
        }

        let sup = Arc::new(SupervisorState {
            binary: binary.to_path_buf(),
            dir: dir.clone(),
            socket: socket.clone(),
            store,
            config,
            control,
            stderr_path,
            cancel: None,
            inner: Mutex::new(SupervisorInner {
                child: None,
                stopping: false,
                paused: false,
                epochs: 0,
                failed: None,
            }),
        });
        Ok(Self {
            dir,
            state,
            socket,
            hook_home,
            world: world.clone(),
            earlier: Vec::new(),
            sup,
        })
    }

    /// Attaches a cooperative cancellation flag shared with the restart supervisor and waits.
    pub fn set_cancel(&mut self, cancel: Arc<AtomicBool>) {
        if let Some(sup) = Arc::get_mut(&mut self.sup) {
            sup.cancel = Some(cancel);
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.sup.is_cancelled()
    }

    /// Returns the number of times the scratch daemon has been started (initial + restarts).
    pub fn epochs(&self) -> usize {
        self.sup.lock_inner().epochs
    }

    /// Returns any restart failure recorded by the supervisor.
    pub fn supervisor_err(&self) -> Result<(), EvalError> {
        if let Some(msg) = self.sup.lock_inner().failed.clone() {
            return Err(EvalError::Message(msg));
        }
        Ok(())
    }

    /// Starts the scratch daemon and waits until `GET /v1/daemon` answers.
    pub fn start(&mut self) -> Result<(), EvalError> {
        {
            let mut inner = self.sup.lock_inner();
            inner.stopping = false;
            inner.paused = false;
            let child = self.sup.spawn_child()?;
            inner.child = Some(child);
            inner.epochs += 1;
        }
        self.ready()
    }

    /// Runs `f` while a scoped supervisor thread restarts the daemon on unexpected kills.
    ///
    /// Uses `std::thread::scope` so the supervisor is always joined and the daemon process
    /// group is always stopped before `run_trial` returns.
    pub fn run_trial<T, F>(&mut self, f: F) -> Result<T, EvalError>
    where
        F: FnOnce(&mut Self) -> Result<T, EvalError>,
    {
        self.start()?;
        let done = AtomicBool::new(false);
        let sup_ref = Arc::clone(&self.sup);
        let result = std::thread::scope(|scope| {
            let watcher = scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    sup_ref.supervise_step();
                    if sup_ref.is_cancelled() {
                        break;
                    }
                    sleep_blocking(Duration::from_millis(20));
                }
            });
            let out = f(self);
            done.store(true, Ordering::Release);
            let _ = watcher.join();
            out
        });
        self.stop();
        result
    }

    fn ready(&self) -> Result<(), EvalError> {
        let started = monotonic_elapsed();
        let limit = Duration::from_secs(20);
        while monotonic_elapsed().saturating_sub(started) < limit {
            if self.is_cancelled() {
                return Err(EvalError::Message("cancelled".to_owned()));
            }
            let exited = {
                let mut inner = self.sup.lock_inner();
                match inner.child.as_mut() {
                    Some(child) => child.try_wait().ok().flatten(),
                    None => None,
                }
            };
            if let Some(status) = exited {
                let tail = self.sup.stderr_tail();
                return Err(EvalError::Message(format!(
                    "swd-harness exited before it answered ({status}): {tail}"
                )));
            }
            if self.get_json("/v1/daemon").is_ok() {
                return Ok(());
            }
            sleep_blocking(Duration::from_millis(20));
        }
        let tail = self.sup.stderr_tail();
        Err(EvalError::Message(format!(
            "swd-harness did not answer GET /v1/daemon within 20 s: {tail}"
        )))
    }

    /// Stops the scratch daemon process group and disables further restarts.
    pub fn stop(&mut self) {
        self.sup.stop();
    }

    /// Pauses supervision, stops the daemon, removes `harness-kept.json`, and restarts.
    pub fn reset(&mut self) -> Result<(), EvalError> {
        let old = {
            let mut inner = self.sup.lock_inner();
            inner.paused = true;
            inner.child.take()
        };
        if let Some(mut c) = old {
            kill_group(&mut c, Duration::from_secs(5));
        }
        let kept = self.state.join("harness-kept.json");
        if kept.exists() {
            let _ = std::fs::remove_file(&kept);
        }
        self.start()
    }

    /// Performs `GET <path>` on the daemon's API socket.
    pub fn get_json(&self, path: &str) -> Result<Value, EvalError> {
        let resp = http::request_with_headers(
            &self.socket,
            "GET",
            path,
            None,
            &[],
            Duration::from_secs(10),
        )
        .map_err(|e| EvalError::Message(format!("GET {path}: {e}")))?;
        if resp.status >= 300 {
            return Err(EvalError::Message(format!(
                "GET {path}: {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| EvalError::Message(format!("GET {path}: decode: {e}")))
    }

    /// Performs `POST <path>` with a JSON body on the daemon's API socket.
    pub fn post_json(&self, path: &str, body: &Value) -> Result<Value, EvalError> {
        let raw = serde_json::to_vec(body)
            .map_err(|e| EvalError::Message(format!("encode body: {e}")))?;
        let resp = http::request_with_headers(
            &self.socket,
            "POST",
            path,
            Some(&raw),
            &[],
            Duration::from_secs(10),
        )
        .map_err(|e| EvalError::Message(format!("POST {path}: {e}")))?;
        if resp.status >= 300 {
            return Err(EvalError::Message(format!(
                "POST {path}: {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            )));
        }
        if resp.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| EvalError::Message(format!("POST {path}: decode: {e}")))
    }

    pub(crate) fn control_get_json(&self, path: &str) -> Result<Value, EvalError> {
        let mut stream = UnixStream::connect(&self.sup.control)
            .map_err(|e| EvalError::Message(format!("control connect: {e}")))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let req = format!("GET {path} HTTP/1.1\r\nHost: harness\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|e| EvalError::Message(format!("control write: {e}")))?;
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .map_err(|e| EvalError::Message(format!("control read: {e}")))?;
        let text = String::from_utf8_lossy(&buf);
        let Some((_, body)) = text.split_once("\r\n\r\n") else {
            return Err(EvalError::Message("malformed control response".to_owned()));
        };
        serde_json::from_str(body).map_err(|e| EvalError::Message(format!("control decode: {e}")))
    }

    /// Reads the daemon's contract version and authority key.
    pub fn authority(&self) -> Result<(i64, String), EvalError> {
        let daemon = self.get_json("/v1/daemon")?;
        let version = daemon
            .get("contract_version")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let key = daemon
            .get("rows")
            .and_then(Value::as_array)
            .and_then(|rows| rows.first())
            .and_then(|r| r.get("key"))
            .and_then(Value::as_str)
            .ok_or_else(|| EvalError::Message("the daemon View has no row".to_owned()))?;
        Ok((version, key.to_owned()))
    }

    /// Reads the current journal sequence number from `GET /v1/daemon`.
    pub fn seq(&self) -> Result<i64, EvalError> {
        let daemon = self.get_json("/v1/daemon")?;
        let cursor = daemon
            .get("cursor")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let (_, tail) = cursor.rsplit_once(':').ok_or_else(|| {
            EvalError::Message(format!(
                "the daemon View's cursor {cursor:?} names no position"
            ))
        })?;
        tail.parse()
            .map_err(|e| EvalError::Message(format!("invalid cursor {cursor:?}: {e}")))
    }

    /// Reads protocol generations map from `GET /v1/daemon`.
    pub fn protocols(&self) -> Result<std::collections::BTreeMap<String, String>, EvalError> {
        let daemon = self.get_json("/v1/daemon")?;
        let proto = daemon
            .get("rows")
            .and_then(Value::as_array)
            .and_then(|r| r.first())
            .and_then(|r| r.get("current"))
            .and_then(|c| c.get("protocol"))
            .cloned()
            .ok_or_else(|| EvalError::Message("the daemon View has no row".to_owned()))?;
        serde_json::from_value(proto)
            .map_err(|e| EvalError::Message(format!("decode protocols: {e}")))
    }

    /// Reads registry generation from `/v1/views/registry?rows=1`.
    pub fn registry(&self) -> Result<i64, EvalError> {
        let view = self.get_json("/v1/views/registry?rows=1")?;
        view.get("rows")
            .and_then(Value::as_array)
            .and_then(|r| r.first())
            .and_then(|r| r.get("generation"))
            .and_then(|g| g.get("registry"))
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                EvalError::Message("the registry View names no registry Generation".to_owned())
            })
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn acquire_lock_preserves_inode_and_writes_holder() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("owner.lock");
        let guard = acquire_lock(&path).expect("first lock");
        let ino1 = std::fs::metadata(&path).expect("meta 1").ino();
        let body = std::fs::read_to_string(&path).expect("read holder");
        assert!(body.contains(&format!("pid {}", std::process::id())));
        let err = acquire_lock(&path).expect_err("second lock must fail");
        assert!(err.to_string().contains("held by another process"));
        let ino2 = std::fs::metadata(&path).expect("meta 2").ino();
        assert_eq!(ino1, ino2);
        drop(guard);
        let _guard2 = acquire_lock(&path).expect("lock succeeds after drop");
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_restarts_killed_daemon_child() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let count_file = tmp.path().join("count.txt");
        let pid_file = tmp.path().join("child.pid");
        let fake_bin = tmp.path().join("fake-swd.sh");
        let script = format!(
            "#!/bin/sh\necho $$ > '{}'\necho x >> '{}'\nsleep 30\n",
            pid_file.display(),
            count_file.display()
        );
        std::fs::write(&fake_bin, script).expect("write fake bin");
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = std::fs::metadata(&fake_bin).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms).expect("chmod");

        let sup = SupervisorState {
            binary: fake_bin,
            dir: tmp.path().to_path_buf(),
            socket: tmp.path().join("sw-api.sock"),
            store: tmp.path().join("swd.db"),
            config: tmp.path().join("sw.yaml"),
            control: tmp.path().join("harness.sock"),
            stderr_path: tmp.path().join("harness.stderr"),
            cancel: None,
            inner: Mutex::new(SupervisorInner {
                child: None,
                stopping: false,
                paused: false,
                epochs: 0,
                failed: None,
            }),
        };

        let child = sup.spawn_child().expect("spawn 1");
        let pid1 = child.id();
        {
            let mut inner = sup.lock_inner();
            inner.child = Some(child);
            inner.epochs = 1;
        }
        // Kill the first daemon child directly to simulate a kill-trial.
        {
            let mut inner = sup.lock_inner();
            if let Some(c) = inner.child.as_mut() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        sup.supervise_step();
        let (epochs, pid2) = {
            let inner = sup.lock_inner();
            (inner.epochs, inner.child.as_ref().map(Child::id))
        };
        assert_eq!(epochs, 2);
        assert_ne!(pid2, Some(pid1));
        assert!(pid2.is_some());
        sup.stop();
    }
}
