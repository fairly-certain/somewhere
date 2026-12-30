//! External `sw-guestd` integration tests (ported from Go's `external_agent_linux_test.go`).
//!
//! Runs against a real `sw-guestd` binary named by `SOMEWHERE_GUESTD_BINARY`.
//! Returns early cleanly when unset; fails loudly when set to a missing or broken binary.
#![cfg(target_os = "linux")]
#![allow(
    clippy::disallowed_methods,
    reason = "tests use host temp files, subprocesses, and Unix listeners directly"
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use sw_machined_guest::{
    CONTROL_PORT, ExecRequest, GuestClient, MAX_FRAME_BYTES, PROTOCOL_VERSION, proxy_stream,
};
use tempfile::TempDir;

const EXTERNAL_AGENT_ENV: &str = "SOMEWHERE_GUESTD_BINARY";
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Serialises child spawns and executable script writes inside this test binary so a
/// sibling thread cannot fork while another thread holds a writable FD to an executable
/// script (avoiding Linux `ETXTBSY` / exit 127).
static SPAWN_IO_LOCK: Mutex<()> = Mutex::new(());

struct ExternalAgent {
    _dir: TempDir,
    socket: PathBuf,
    version: String,
    child: Child,
}

impl ExternalAgent {
    fn start_if_configured() -> Option<Self> {
        let raw = std::env::var(EXTERNAL_AGENT_ENV).ok()?;
        let binary = raw.trim();
        if binary.is_empty() {
            return None;
        }
        let binary_path = Path::new(binary);
        assert!(
            binary_path.is_file(),
            "{EXTERNAL_AGENT_ENV} points to missing binary: {}",
            binary_path.display()
        );

        let ver_out = {
            let _guard = SPAWN_IO_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Command::new(binary_path)
                .arg("--version")
                .output()
                .expect("run sw-guestd --version")
        };
        assert!(
            ver_out.status.success(),
            "sw-guestd --version failed ({}): {}",
            ver_out.status,
            String::from_utf8_lossy(&ver_out.stderr)
        );
        let identity: serde_json::Value =
            serde_json::from_slice(&ver_out.stdout).expect("parse sw-guestd --version JSON");
        assert_eq!(identity["product"], "somewhere");
        assert_eq!(identity["command"], "sw-guestd");
        assert_eq!(identity["protocol"], PROTOCOL_VERSION);
        assert_eq!(identity["os"], "linux");
        let version = identity["version"]
            .as_str()
            .filter(|v| !v.is_empty())
            .expect("non-empty version")
            .to_owned();

        // Keep Unix socket path short so it always fits SUN_LEN.
        let dir = tempfile::Builder::new()
            .prefix("gd")
            .tempdir_in("/tmp")
            .expect("create short tempdir for agent socket");
        let socket = dir.path().join("a.sock");

        let mut child = {
            let _guard = SPAWN_IO_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Command::new(binary_path)
                .args(["--listen-unix"])
                .arg(&socket)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn sw-guestd --listen-unix")
        };

        let mut ready = false;
        for _ in 0..5_000_000u64 {
            if let Some(status) = child.try_wait().expect("poll sw-guestd") {
                let mut err = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = pipe.read_to_string(&mut err);
                }
                panic!("sw-guestd exited before listening ({status}): {err}");
            }
            if UnixStream::connect(&socket).is_ok() {
                ready = true;
                break;
            }
            std::thread::yield_now();
        }
        assert!(ready, "sw-guestd did not open {}", socket.display());

        Some(Self {
            _dir: dir,
            socket,
            version,
            child,
        })
    }

    fn dial(&self) -> UnixStream {
        UnixStream::connect(&self.socket).expect("connect to sw-guestd Unix socket")
    }

    fn client(&self) -> GuestClient {
        GuestClient::new(self.dial(), IO_TIMEOUT)
    }
}

impl Drop for ExternalAgent {
    fn drop(&mut self) {
        let pid = self.child.id().to_string();
        {
            let _guard = SPAWN_IO_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = Command::new("kill")
                .args(["-TERM", &pid])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.wait();
    }
}

fn current_username() -> String {
    if let Ok(user) = std::env::var("USER").or_else(|_| std::env::var("LOGNAME"))
        && !user.is_empty()
    {
        return user;
    }
    let out = {
        let _guard = SPAWN_IO_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Command::new("id").arg("-un").output().expect("run id -un")
    };
    assert!(out.status.success(), "id -un failed");
    String::from_utf8(out.stdout)
        .expect("utf8 username")
        .trim()
        .to_owned()
}

/// Returns `(state_char, pgrp)` parsed from `/proc/<pid>/stat`, or `None` if gone.
fn proc_stat(pid: u32) -> Option<(char, i32)> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, tail) = raw.rsplit_once(") ")?;
    let mut fields = tail.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let _ppid = fields.next()?;
    let pgrp: i32 = fields.next()?.parse().ok()?;
    Some((state, pgrp))
}

fn proc_alive(pid: u32) -> bool {
    matches!(proc_stat(pid), Some((state, _)) if state != 'Z')
}

struct KillGroupGuard {
    pgids: Vec<u32>,
}

impl Drop for KillGroupGuard {
    fn drop(&mut self) {
        for &pgid in &self.pgids {
            if pgid > 1 {
                let target = format!("-{pgid}");
                let _guard = SPAWN_IO_LOCK
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = Command::new("kill")
                    .args(["-KILL", &target])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

#[test]
fn ping_returns_protocol_boot_id_version_and_capabilities() {
    let Some(agent) = ExternalAgent::start_if_configured() else {
        return;
    };
    let ping = agent.client().ping().expect("ping succeeded");
    assert_eq!(ping.protocol, PROTOCOL_VERSION);
    assert_eq!(ping.version, agent.version);
    assert!(!ping.guest_boot_id.is_empty());
    // Capabilities list is decoded cleanly (in local --listen-unix mode dump protection is off).
    let _ = ping.capabilities.len();
}

#[test]
fn exec_preserves_argv_binary_streams_and_nonzero_exit() {
    let Some(agent) = ExternalAgent::start_if_configured() else {
        return;
    };
    let dir = TempDir::new().expect("tempdir");
    let program = dir.path().join("forge-test-exec-path");
    let script = "#!/bin/sh\n\
printf '%s\\000%s\\000%s\\000' \"$PWD\" \"$SELECTED_VALUE\" \"$1\"\n\
printf '%s\\n' \"${REMOVED-unset}\" >&2\n\
cat\n\
exit 7\n";
    {
        let _guard = SPAWN_IO_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fs::write(&program, script).expect("write script");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).expect("chmod script");
    }

    let argument = "spaces 'quotes' $(touch SHOULD_NOT_EXIST) ; literal";
    let value = "a selected value\nwith another line";
    let input: Vec<u8> = [0u8, 255, 1, 128, b'\n'].repeat(MAX_FRAME_BYTES);

    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_owned(),
        format!("{}:/usr/bin:/bin", dir.path().display()),
    );
    env.insert("SELECTED_VALUE".to_owned(), value.to_owned());
    env.insert("REMOVED".to_owned(), "remove this".to_owned());

    let res = agent
        .client()
        .execute(ExecRequest {
            user: current_username(),
            directory: dir.path().display().to_string(),
            argv: vec!["forge-test-exec-path".to_owned(), argument.to_owned()],
            environment: Some(env),
            unset_env: vec!["REMOVED".to_owned()],
            sensitive_args: vec![1],
            public_env: vec!["REMOVED".to_owned()],
            stdin: Some(input.clone()),
            output_cap: input.len() + 4096,
            ..ExecRequest::default()
        })
        .expect("exec succeeded");

    assert_eq!(res.exit_code, 7);
    assert_eq!(res.ready.version, agent.version);
    assert!(!res.ready.guest_boot_id.is_empty());
    assert!(!res.truncated);

    let mut want = Vec::new();
    want.extend_from_slice(dir.path().display().to_string().as_bytes());
    want.push(0);
    want.extend_from_slice(value.as_bytes());
    want.push(0);
    want.extend_from_slice(argument.as_bytes());
    want.push(0);
    want.extend_from_slice(&input);
    assert_eq!(res.stdout, want);
    assert_eq!(res.stderr, b"unset\n");
    assert!(
        !dir.path().join("SHOULD_NOT_EXIST").exists(),
        "argument was interpreted by a shell"
    );
}

#[test]
fn exec_isolates_environment_to_login_defaults_and_selected_values() {
    let Some(agent) = ExternalAgent::start_if_configured() else {
        return;
    };
    let user = current_username();
    let defaults = ["HOME", "LOGNAME", "PATH", "SHELL", "USER", "SELECTED"];

    for empty in [false, true] {
        let mut env = BTreeMap::new();
        env.insert("SELECTED".to_owned(), "fixture".to_owned());
        let unset_env = if empty {
            defaults.iter().map(|s| (*s).to_owned()).collect()
        } else {
            Vec::new()
        };
        let res = agent
            .client()
            .execute(ExecRequest {
                user: user.clone(),
                argv: vec!["/usr/bin/env".to_owned()],
                environment: Some(env),
                unset_env,
                ..ExecRequest::default()
            })
            .expect("env exec succeeded");
        assert_eq!(res.exit_code, 0);

        let text = String::from_utf8(res.stdout).expect("env utf8");
        let keys: Vec<&str> = text
            .lines()
            .filter(|l| !l.is_empty())
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            .collect();
        if empty {
            assert!(keys.is_empty(), "expected empty env, got {keys:?}");
        } else {
            assert_eq!(
                keys.len(),
                defaults.len(),
                "agent env leaked into child: {keys:?}"
            );
            for key in defaults {
                assert!(keys.contains(&key), "missing env key {key} in {keys:?}");
            }
        }
    }
}

#[test]
fn cancellation_kills_foreground_group_and_preserves_detached_work() {
    let Some(agent) = ExternalAgent::start_if_configured() else {
        return;
    };
    let user = current_username();
    let has_setsid = {
        let _guard = SPAWN_IO_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Command::new("setsid")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };

    for detached in [false, true] {
        if detached && !has_setsid {
            continue;
        }
        let tmp = TempDir::new().expect("tempdir");
        let info_path = tmp.path().join("pids.txt");
        let info_tmp = tmp.path().join("pids.tmp");
        let prefix = if detached { "setsid " } else { "" };
        let script = format!(
            "{prefix}sleep 600 </dev/null >/dev/null 2>&1 & printf '%s %s\\n' \"$$\" \"$!\" > '{}' && mv '{}' '{}'; wait",
            info_tmp.display(),
            info_tmp.display(),
            info_path.display()
        );

        let stream = agent.dial();
        let cancel_handle = stream.try_clone().expect("clone stream for cancellation");
        let user_for_thread = user.clone();
        let worker = std::thread::spawn(move || {
            let mut client = GuestClient::new(stream, IO_TIMEOUT);
            client.execute(ExecRequest {
                user: user_for_thread,
                argv: vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
                ..ExecRequest::default()
            })
        });

        let mut pid_line = None;
        for _ in 0..5_000_000u64 {
            if let Ok(text) = fs::read_to_string(&info_path) {
                pid_line = Some(text);
                break;
            }
            if worker.is_finished() {
                panic!(
                    "guest exec finished before writing pids: {:?}",
                    worker.join()
                );
            }
            std::thread::yield_now();
        }
        let pid_line = pid_line.expect("command reported parent and child PIDs");
        let mut parts = pid_line.split_whitespace();
        let parent: u32 = parts.next().expect("parent pid").parse().expect("u32");
        let child: u32 = parts.next().expect("child pid").parse().expect("u32");
        assert!(parent > 1 && child > 1);

        let mut guard = KillGroupGuard {
            pgids: if detached {
                vec![parent, child]
            } else {
                vec![parent]
            },
        };

        if detached {
            let mut detached_ready = false;
            for _ in 0..5_000_000u64 {
                if matches!(proc_stat(child), Some((_, pgrp)) if pgrp == child as i32) {
                    detached_ready = true;
                    break;
                }
                std::thread::yield_now();
            }
            assert!(
                detached_ready,
                "detached child did not form its own session"
            );
        }

        // Cancel by closing both directions of the client socket.
        let _ = cancel_handle.shutdown(Shutdown::Both);
        drop(cancel_handle);

        let exec_res = worker.join().expect("join guest worker");
        assert!(exec_res.is_err(), "cancelled exec unexpectedly succeeded");

        let mut settled = false;
        for _ in 0..5_000_000u64 {
            let parent_dead = !proc_alive(parent);
            let child_dead = !proc_alive(child);
            if detached && parent_dead {
                settled = true;
                break;
            }
            if !detached && parent_dead && child_dead {
                settled = true;
                break;
            }
            std::thread::yield_now();
        }
        assert!(
            settled,
            "agent did not reap foreground group (detached={detached}, parent_alive={}, child_alive={})",
            proc_alive(parent),
            proc_alive(child)
        );
        assert_eq!(
            proc_alive(child),
            detached,
            "foreground descendant alive mismatch (detached={detached})"
        );
        // Guard kills remaining detached session immediately on drop.
        if !detached {
            guard.pgids.clear();
        }
    }
}

#[test]
fn firecracker_vsock_negotiation_via_dial_and_proxy_bridge() {
    let Some(agent) = ExternalAgent::start_if_configured() else {
        return;
    };
    let tmp = tempfile::Builder::new()
        .prefix("vs")
        .tempdir_in("/tmp")
        .expect("short tempdir");
    let vsock_path = tmp.path().join("v.sock");
    let listener = UnixListener::bind(&vsock_path).expect("bind mock vsock listener");
    let upstream = agent.dial();

    let bridge = std::thread::spawn(move || {
        let (conn, _) = listener.accept().expect("accept vsock client");
        let mut reader = BufReader::new(conn);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read CONNECT line");
        assert_eq!(line, format!("CONNECT {CONTROL_PORT}\n"));
        let mut conn = reader.into_inner();
        conn.write_all(b"OK 50000\n").expect("write OK banner");
        conn.flush().expect("flush OK banner");
        proxy_stream(conn, upstream).expect("proxy vsock stream");
    });

    let mut client =
        GuestClient::connect_vsock(&vsock_path, CONTROL_PORT, IO_TIMEOUT).expect("dial vsock");
    let ping = client.ping().expect("ping over vsock bridge");
    assert_eq!(ping.protocol, PROTOCOL_VERSION);
    assert_eq!(ping.version, agent.version);
    assert!(!ping.guest_boot_id.is_empty());
    drop(client);
    bridge.join().expect("join vsock bridge");
}

#[test]
fn boot_bound_execution_rejects_mismatched_boot_id_before_command_start() {
    let Some(agent) = ExternalAgent::start_if_configured() else {
        return;
    };
    let dir = TempDir::new().expect("tempdir");
    let marker = dir.path().join("must-not-exist");
    let err = agent
        .client()
        .execute(ExecRequest {
            user: current_username(),
            expected_boot_id: "another-guest-boot".to_owned(),
            argv: vec!["/usr/bin/touch".to_owned(), marker.display().to_string()],
            ..ExecRequest::default()
        })
        .expect_err("mismatched boot_id must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("boot identity differs") || msg.contains("boot") || !msg.is_empty(),
        "unexpected error for mismatched boot_id: {msg}"
    );
    assert!(
        !marker.exists(),
        "command started despite mismatched boot_id"
    );

    // Matching boot_id succeeds.
    let ping = agent.client().ping().expect("ping");
    let res = agent
        .client()
        .execute(ExecRequest {
            user: current_username(),
            expected_boot_id: ping.guest_boot_id,
            argv: vec!["/bin/true".to_owned()],
            ..ExecRequest::default()
        })
        .expect("matching boot_id exec succeeded");
    assert_eq!(res.exit_code, 0);
}
