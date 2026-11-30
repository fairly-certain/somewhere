//! Live hot-swap and `KillMode=process` SIGTERM tests for `sw-guestd`.
//!
//! Readiness polling uses Linux `inotify` + `poll` + `yield_now` without `std::thread::sleep` or
//! wall-clock reads, obeying `no-real-time-in-tests`. Every spawned child process is owned by a
//! `Drop` guard that kills and reaps it even if an assertion panics.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: real processes, files and waits, and a panic is the failure report"
)]

use std::ffi::CString;
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use sw_guest_protocol::frame::{self, EXIT, OUTPUT, READY, REQUEST};
use sw_guest_protocol::json::{self, Value};
use sw_guest_protocol::mux::MuxClient;
use sw_guest_protocol::request::{Request, decode_ready, encode_request};

const ELF_IDENTITY: &[u8] = b"somewhere:sw-guestd:protocol=1\0";
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "sw-guestd-hotswap-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child already waited").id()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.0.as_mut().expect("child already waited").try_wait()
    }

    fn wait(&mut self) -> std::process::ExitStatus {
        self.0.take().expect("child already waited").wait().unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct DetachedPidGuard(Option<libc::pid_t>);

impl DetachedPidGuard {
    fn new(pid: libc::pid_t) -> Self {
        Self(Some(pid))
    }

    fn pid(&self) -> libc::pid_t {
        self.0.expect("detached pid")
    }
}

impl Drop for DetachedPidGuard {
    #[expect(
        unsafe_code,
        reason = "test: kills detached background sleep process on Drop"
    )]
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            // SAFETY: `pid` was spawned by this test as a detached background `sleep`; SIGKILL
            // ensures cleanup even on panic.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
}

#[expect(
    unsafe_code,
    reason = "test: sends SIGTERM to verify graceful KillMode=process shutdown"
)]
fn send_sigterm(pid: u32) {
    // SAFETY: `pid` is a live child process owned by this test.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0, "SIGTERM failed for pid {pid}");
}

#[expect(
    unsafe_code,
    reason = "test: checks whether the detached sibling process is alive without sleeping"
)]
fn pid_alive(pid: libc::pid_t) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let rest = stat.rsplit(')').next().unwrap_or("").trim_start();
    let state_ok = !rest.is_empty() && !rest.starts_with('Z') && !rest.starts_with('X');
    // SAFETY: signal 0 checks process existence without sending a signal.
    state_ok && unsafe { libc::kill(pid, 0) } == 0
}

struct DirWatcher(OwnedFd);

impl DirWatcher {
    #[expect(
        unsafe_code,
        reason = "test: opens an inotify watch on the test socket directory"
    )]
    fn watch(dir: &Path) -> Self {
        // SAFETY: integer flags only.
        let raw = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
        assert!(
            raw >= 0,
            "inotify_init1 failed: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: `raw` is a fresh owned inotify descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let c_dir = CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `fd` is a valid inotify fd and `c_dir` is NUL-terminated.
        let wd = unsafe {
            libc::inotify_add_watch(
                fd.as_raw_fd(),
                c_dir.as_ptr(),
                libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_ATTRIB,
            )
        };
        assert!(
            wd >= 0,
            "inotify_add_watch failed: {}",
            std::io::Error::last_os_error()
        );
        Self(fd)
    }

    #[expect(
        unsafe_code,
        reason = "test: polls the inotify descriptor with a failure bound"
    )]
    fn wait_event(&self) {
        let mut pfd = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: `pfd` points to one live pollfd.
            let rc = unsafe { libc::poll(&mut pfd, 1, 10_000) };
            if rc < 0 && std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            assert!(rc > 0, "timed out waiting for socket readiness event");
            let mut buf = [0u8; 4096];
            // SAFETY: `buf` is a live writable buffer and `self.0` is open.
            let _ = unsafe { libc::read(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            return;
        }
    }
}

fn spawn_agent(binary: &Path, socket: &Path, allow_root: &Path) -> ChildGuard {
    let watcher = DirWatcher::watch(socket.parent().unwrap());
    let mut child = ChildGuard::new(
        Command::new(binary)
            .arg("--listen-unix")
            .arg(socket)
            .arg("--allow-root")
            .arg(allow_root)
            .spawn()
            .unwrap(),
    );
    let mut yields = 0usize;
    loop {
        match UnixStream::connect(socket) {
            Ok(stream) => {
                drop(stream);
                return child;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("sw-guestd exited before listening: {status}");
                }
                watcher.wait_event();
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::PermissionDenied
                ) =>
            {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("sw-guestd exited before listening: {status}");
                }
                yields += 1;
                assert!(yields < 100_000, "socket bound but never accepted: {err}");
                std::thread::yield_now();
            }
            Err(err) => panic!("unexpected connect error while waiting for readiness: {err}"),
        }
    }
}

fn user() -> String {
    let out = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn v1(socket: &Path, request: &Request) -> Vec<(u8, Vec<u8>)> {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    frame::write_frame(&mut stream, REQUEST, &encode_request(request)).unwrap();
    let mut frames = Vec::new();
    while let Ok(next) = frame::read_frame(&mut stream) {
        frames.push(next);
    }
    frames
}

fn ping_v1(socket: &Path) -> sw_guest_protocol::request::Ready {
    let frames = v1(
        socket,
        &Request {
            protocol: 1,
            method: "ping".into(),
            ..Request::default()
        },
    );
    assert_eq!(frames.len(), 1, "expected single READY frame");
    assert_eq!(frames[0].0, READY);
    let ready = decode_ready(&frames[0].1).unwrap();
    assert_eq!(ready.protocol, 1);
    assert!(!ready.boot_id.is_empty());
    assert!(!ready.version.is_empty());
    ready
}

#[expect(
    unsafe_code,
    reason = "test: checks whether running as root to guard worker-mode subtest"
)]
fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn json_field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let Value::Object(members) = value else {
        return None;
    };
    members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

#[test]
fn binary_exposes_elf_identity_and_version_json() {
    let bin_path = Path::new(env!("CARGO_BIN_EXE_sw-guestd"));
    let bytes = std::fs::read(bin_path).unwrap();
    assert!(
        bytes.windows(ELF_IDENTITY.len()).any(|w| w == ELF_IDENTITY),
        "ELF binary missing .sw.guestd identity marker"
    );

    let out = Command::new(bin_path).arg("--version").output().unwrap();
    assert!(out.status.success(), "--version failed: {}", out.status);
    let parsed = json::whole_value(&out.stdout).expect("--version must output valid JSON");
    for key in [
        "product",
        "command",
        "version",
        "commit",
        "build_date",
        "os",
        "arch",
    ] {
        assert!(
            matches!(json_field(&parsed, key), Some(Value::String(s)) if !s.is_empty()),
            "missing or empty string field {key:?} in {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    assert_eq!(
        json_field(&parsed, "product"),
        Some(&Value::String("somewhere".into()))
    );
    assert_eq!(
        json_field(&parsed, "command"),
        Some(&Value::String("sw-guestd".into()))
    );
    assert_eq!(
        json_field(&parsed, "protocol"),
        Some(&Value::Number("1".into()))
    );
}

#[test]
fn hot_swap_preserves_boot_id_and_sibling_processes_on_sigterm() {
    let dir = TempDir::new("swap");
    let bin_dir = dir.path().join("bin");
    let work_dir = dir.path().join("work");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();

    let live_bin = bin_dir.join("sw-guestd");
    let staged_bin = bin_dir.join("sw-guestd.v2.staged");
    let src_bin = Path::new(env!("CARGO_BIN_EXE_sw-guestd"));
    std::fs::copy(src_bin, &live_bin).unwrap();
    std::fs::copy(src_bin, &staged_bin).unwrap();
    std::fs::set_permissions(&live_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&staged_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Sibling background process running independently in the guest alongside sw-guestd.
    let mut sibling = ChildGuard::new(Command::new("sleep").arg("60").spawn().unwrap());
    let sibling_pid = sibling.id() as libc::pid_t;
    assert!(pid_alive(sibling_pid), "sibling must start alive");

    let socket = dir.path().join("agent.sock");
    let mut v1_agent = spawn_agent(&live_bin, &socket, &work_dir);
    let v1_pid = v1_agent.id();
    let v1_ready = ping_v1(&socket);

    // Spawn a detached guest background process through v1 exec (stdio redirected so sh exits).
    let spawn_detached = v1(
        &socket,
        &Request {
            protocol: 1,
            method: "exec".into(),
            user: user(),
            argv: vec![
                "sh".into(),
                "-c".into(),
                "sleep 60 </dev/null >/dev/null 2>&1 & printf '%s\\n' \"$!\"".into(),
            ],
            ..Request::default()
        },
    );
    assert_eq!(spawn_detached.len(), 3);
    assert_eq!(spawn_detached[0].0, READY);
    assert_eq!(spawn_detached[1].0, OUTPUT);
    assert_eq!(spawn_detached[2].0, EXIT);
    assert_eq!(spawn_detached[2].1, b"0");
    let detached_pid: libc::pid_t = String::from_utf8(spawn_detached[1].1.clone())
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let detached = DetachedPidGuard::new(detached_pid);
    assert!(
        pid_alive(detached.pid()),
        "detached background process must be alive"
    );

    // Swap binary on disk while v1 is running, then stop v1 cleanly with SIGTERM (KillMode=process).
    std::fs::rename(&staged_bin, &live_bin).unwrap();
    send_sigterm(v1_pid);
    let status = v1_agent.wait();
    assert!(
        status.success(),
        "v1 did not exit cleanly on SIGTERM: {status}"
    );

    // v1 closed its listening socket before exiting.
    let closed_err = UnixStream::connect(&socket).unwrap_err();
    assert_eq!(closed_err.kind(), ErrorKind::ConnectionRefused);

    // Unlink old socket path and start v2 from the swapped binary.
    std::fs::remove_file(&socket).unwrap();
    let v2_agent = spawn_agent(&live_bin, &socket, &work_dir);
    assert_ne!(v2_agent.id(), v1_pid);

    let v2_ready = ping_v1(&socket);
    assert_eq!(v2_ready.boot_id, v1_ready.boot_id);
    assert_eq!(v2_ready.version, v1_ready.version);

    // Sibling and detached background processes remain alive untouched across the swap.
    assert_eq!(sibling.try_wait().unwrap(), None);
    assert!(pid_alive(sibling_pid), "sibling died during hot-swap");
    assert!(
        pid_alive(detached.pid()),
        "detached guest process died during hot-swap"
    );

    // v2 serves exec normally.
    let exec_v2 = v1(
        &socket,
        &Request {
            protocol: 1,
            method: "exec".into(),
            user: user(),
            argv: vec!["echo".into(), "v2-live".into()],
            ..Request::default()
        },
    );
    let kinds: Vec<u8> = exec_v2.iter().map(|(k, _)| *k).collect();
    assert_eq!(kinds, [READY, OUTPUT, EXIT]);
    assert_eq!(exec_v2[1].1, b"v2-live\n");
    assert_eq!(exec_v2[2].1, b"0");
}

#[test]
fn sigterm_closes_active_v2_session_and_socket_without_killing_siblings() {
    if is_root() {
        return;
    }
    let dir = TempDir::new("v2-sigterm");
    let work_dir = dir.path().join("work");
    std::fs::create_dir_all(&work_dir).unwrap();

    let mut sibling = ChildGuard::new(Command::new("sleep").arg("60").spawn().unwrap());
    let sibling_pid = sibling.id() as libc::pid_t;

    let socket = dir.path().join("agent.sock");
    let mut agent = spawn_agent(
        Path::new(env!("CARGO_BIN_EXE_sw-guestd")),
        &socket,
        &work_dir,
    );
    let pid = agent.id();

    let client = MuxClient::connect_unix(&socket, &user(), "", Duration::from_secs(10)).unwrap();
    let ping = client
        .call("ping", "", b"{}", Some(Duration::from_secs(10)))
        .unwrap();
    assert!(String::from_utf8(ping).unwrap().contains("\"protocol\":2"));

    // Send SIGTERM while a v2 MuxClient session is still open.
    send_sigterm(pid);
    let status = agent.wait();
    assert!(
        status.success(),
        "agent did not exit cleanly on SIGTERM: {status}"
    );
    drop(client);

    let closed_err = UnixStream::connect(&socket).unwrap_err();
    assert_eq!(closed_err.kind(), ErrorKind::ConnectionRefused);
    assert_eq!(sibling.try_wait().unwrap(), None);
    assert!(pid_alive(sibling_pid), "sibling died on v2 SIGTERM");
}
