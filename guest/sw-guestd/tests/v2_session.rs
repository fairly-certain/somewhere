//! The agent end to end in local test mode (`--listen-unix`): v1 clients still get exactly
//! the v1 protocol, and a v2 session runs concurrent workspace calls through the per-user
//! worker the agent starts by re-executing itself.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: real processes, files and waits, and a panic is the failure report"
)]

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::OwnedFd;
use rustix::fs::inotify;
use std::mem::MaybeUninit;
use std::os::fd::FromRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sw_guest_protocol::b64;
use sw_guest_protocol::frame::{self, EXIT, FAILURE, OUTPUT, READY, REQUEST};
use sw_guest_protocol::mux::{CallError, MuxClient};
use sw_guest_protocol::request::{Request, decode_ready, encode_request};
use sw_guest_protocol::sha256;
use sw_guest_protocol::v2::{self, CALL};
use sw_guest_protocol::wire::{
    CasApplyFile, CasApplyReq, CasManifestReq, CasMissingReq, CasPutReq, Edit, EditOp, ExecRequest,
    ListRequest, PatchRequest, ReadItem, ReadRequest, SearchRequest, StatRequest, TransferAbortReq,
    TransferCommitReq, TransferReadReq, TransferStageWriteReq, TransferStatReq, Wire,
};

const WAIT: Option<Duration> = Some(Duration::from_secs(30));

struct Agent {
    child: Child,
    socket: PathBuf,
    base: PathBuf,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

#[expect(
    unsafe_code,
    reason = "test: the worker refuses root, so the tests skip there"
)]
fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
    unsafe { libc::geteuid() == 0 }
}

fn watch_listener(path: &Path) -> OwnedFd {
    let watch = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)
        .expect("create listener watch");
    // listen_unix changes the socket mode after bind has started listening.
    inotify::add_watch(&watch, path.parent().unwrap(), inotify::WatchFlags::ATTRIB)
        .expect("watch the listener directory");
    watch
}

fn wait_for_listener(watch: &OwnedFd, path: &Path) {
    let mut ready = [PollFd::new(watch, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    assert_eq!(
        poll(&mut ready, Some(&timeout)).unwrap(),
        1,
        "no listener at {path:?}"
    );
    let mut buffer = [MaybeUninit::uninit(); 512];
    let mut events = inotify::Reader::new(watch, &mut buffer);
    let file = path.file_name().unwrap().as_bytes();
    loop {
        match events.next() {
            Ok(event)
                if event
                    .file_name()
                    .is_some_and(|name| name.to_bytes() == file) =>
            {
                return;
            }
            Ok(_) => {}
            Err(error) => panic!("no listener event for {path:?}: {error}"),
        }
    }
}

fn start(name: &str) -> Option<Agent> {
    if is_root() {
        eprintln!("skipped: the workspace worker never runs as root");
        return None;
    }
    let base = std::env::temp_dir().join(format!("forge-v2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("work/src")).unwrap();
    std::fs::write(base.join("work/src/a.rs"), "fn alpha() {}\nfn beta() {}\n").unwrap();
    std::fs::write(base.join("outside"), "secret\n").unwrap();
    std::os::unix::fs::symlink("../../outside", base.join("work/src/escape")).unwrap();
    let socket = base.join("agent.sock");
    let watch = watch_listener(&socket);
    let child = Command::new(env!("CARGO_BIN_EXE_sw-guestd"))
        .arg("--listen-unix")
        .arg(&socket)
        .arg("--allow-root")
        .arg(base.join("work"))
        .spawn()
        .unwrap();
    let agent = Agent {
        child,
        socket,
        base,
    };
    wait_for_listener(&watch, &agent.socket);
    Some(agent)
}

fn user() -> String {
    let out = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// One v1 request; returns the frames the agent sent until it closed.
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

#[test]
fn v1_clients_see_the_v1_protocol_unchanged() {
    let Some(agent) = start("v1") else { return };
    let ping = v1(
        &agent.socket,
        &Request {
            protocol: 1,
            method: "ping".into(),
            ..Request::default()
        },
    );
    assert_eq!(ping.len(), 1);
    assert_eq!(ping[0].0, READY);
    let text = String::from_utf8(ping[0].1.clone()).unwrap();
    assert!(text.starts_with(r#"{"protocol":1,"version":"#), "{text}");
    assert!(
        !text.contains("fs.read"),
        "v1 readiness advertises no v2 methods: {text}"
    );
    assert_eq!(decode_ready(&ping[0].1).unwrap().protocol, 1);
    let exec = v1(
        &agent.socket,
        &Request {
            protocol: 1,
            method: "exec".into(),
            user: user(),
            argv: vec!["echo".into(), "hi".into()],
            ..Request::default()
        },
    );
    let kinds: Vec<u8> = exec.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(kinds, [READY, OUTPUT, EXIT]);
    assert_eq!(
        (exec[1].1.as_slice(), exec[2].1.as_slice()),
        (&b"hi\n"[..], &b"0"[..])
    );
    for (protocol, method) in [(1, "session"), (2, "exec"), (3, "session")] {
        let refused = v1(
            &agent.socket,
            &Request {
                protocol,
                method: method.into(),
                ..Request::default()
            },
        );
        assert_eq!(refused[0].0, FAILURE, "protocol {protocol} {method}");
    }
}

#[test]
fn a_v2_session_runs_concurrent_workspace_calls_in_the_user_worker() {
    let Some(agent) = start("v2") else { return };
    let user = user();
    let client = Arc::new(
        MuxClient::connect_unix(&agent.socket, &user, "", Duration::from_secs(10)).unwrap(),
    );
    assert_eq!(client.ready().protocol, 2);
    for capability in [
        "fs.read",
        "fs.patch",
        "fs.search",
        "fs.stat",
        "fs.list",
        "exec.warm",
    ] {
        assert!(client.supports(capability), "{capability}");
    }
    let root = agent.base.join("work").to_str().unwrap().to_owned();
    // Eight threads at once, each with its own file, over the one connection.
    let workers: Vec<_> = (0..8)
        .map(|n| {
            let client = Arc::clone(&client);
            let root = root.clone();
            std::thread::spawn(move || {
                let path = format!("src/t{n}.txt");
                let patch = PatchRequest {
                    root: root.clone(),
                    edits: vec![Edit {
                        path: path.clone(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: format!("thread {n}\n").into_bytes(),
                            create_parents: false,
                            overwrite: false,
                        },
                    }],
                    ..PatchRequest::default()
                };
                let patched = client.invoke(&patch, WAIT).unwrap();
                assert!(patched.applied, "{:?}", patched.error);
                let read = ReadRequest {
                    root: root.clone(),
                    items: vec![ReadItem {
                        path: path.clone(),
                        ..ReadItem::default()
                    }],
                    ..ReadRequest::default()
                };
                let item = client.invoke(&read, WAIT).unwrap().items.remove(0);
                assert_eq!(item.content, format!("thread {n}\n"));
                assert_eq!(item.sha256, patched.after_digests[0].sha256);
                let exec = ExecRequest::from_json(
                    format!(r#"{{"root":{root:?},"steps":[{{"argv":["cat","{path}"]}},{{"argv":["id","-u"]}}]}}"#)
                        .as_bytes(),
                )
                .unwrap();
                let ran = client.invoke(&exec, WAIT).unwrap();
                assert!(ran.ok, "{ran:?}");
                assert_eq!(ran.steps[0].stdout, format!("thread {n}\n"));
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let search = SearchRequest {
        root: root.clone(),
        pattern: "beta".into(),
        literal: true,
        ..SearchRequest::default()
    };
    let found = client.invoke(&search, WAIT).unwrap();
    assert_eq!(found.matches.len(), 1, "{found:?}");
    assert_eq!(
        (found.matches[0].path.as_str(), found.matches[0].line),
        ("src/a.rs", 2)
    );
    let listed = client
        .invoke(
            &ListRequest {
                root: root.clone(),
                path: "src".into(),
                ..ListRequest::default()
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(listed.entries.len(), 10, "{listed:?}");
    let stat = client
        .invoke(
            &StatRequest {
                root: root.clone(),
                paths: vec!["src/a.rs".into(), "src/escape".into()],
                include_sha256: true,
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(
        stat.items[0].sha256,
        Some(sha256::tagged(b"fn alpha() {}\nfn beta() {}\n"))
    );
    assert_eq!(stat.items[1].kind.as_deref(), Some("symlink"));
    // A link out of the root is refused; a stale digest writes nothing.
    let escape = client
        .invoke(
            &ReadRequest {
                root: root.clone(),
                items: vec![ReadItem {
                    path: "src/escape".into(),
                    ..ReadItem::default()
                }],
                ..ReadRequest::default()
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(
        escape.items[0].error.as_ref().unwrap().code,
        "escape_refused"
    );
    let stale = client
        .invoke(
            &PatchRequest {
                root: root.clone(),
                edits: vec![Edit {
                    path: "src/a.rs".into(),
                    expected_sha256: Some(sha256::tagged(b"old")),
                    op: EditOp::DeleteFile,
                }],
                ..PatchRequest::default()
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(stale.error.unwrap().code, "stale_digest");
    assert!(agent.base.join("work/src/a.rs").exists());
    // A root outside the user's home and the agent's test roots is refused.
    let outside = client.invoke(
        &StatRequest {
            root: agent.base.to_str().unwrap().to_owned(),
            paths: vec!["outside".into()],
            include_sha256: false,
        },
        WAIT,
    );
    match outside {
        Err(CallError::Failure(failure)) => assert_eq!(failure.code, "escape_refused"),
        other => panic!("{other:?}"),
    }
    // The session is bound to its user: no call may name another.
    for other in ["root", "nobody"] {
        match client.invoke_as(other, &search, WAIT) {
            Err(CallError::Failure(failure)) => assert_eq!(failure.code, "user_mismatch"),
            other => panic!("{other:?}"),
        }
    }
    assert!(client.invoke_as(&user, &search, WAIT).is_ok());
    match client.call("ping", "", b"{}", WAIT) {
        Ok(reply) => assert!(
            String::from_utf8(reply)
                .unwrap()
                .contains(r#""protocol":2"#)
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_timed_out_call_is_cancelled_in_the_worker() {
    let Some(agent) = start("cancel") else { return };
    let client =
        MuxClient::connect_unix(&agent.socket, &user(), "", Duration::from_secs(10)).unwrap();
    let marker = agent.base.join("work/finished");
    let root = agent.base.join("work");
    let slow = ExecRequest::from_json(
        format!(
            r#"{{"root":{:?},"argv":["sh","-c","sleep 1; touch {}"]}}"#,
            root.display(),
            marker.display()
        )
        .as_bytes(),
    )
    .unwrap();
    match client.invoke(&slow, Some(Duration::from_millis(300))) {
        Err(CallError::Timeout) => {}
        other => panic!("{other:?}"),
    }
    // The cancel killed the step's group, so its marker never appears; the guest waits past
    // the step's own sleep before looking.
    let check = ExecRequest::from_json(
        format!(
            r#"{{"root":{:?},"argv":["sh","-c","sleep 2; test ! -e {}"]}}"#,
            root.display(),
            marker.display()
        )
        .as_bytes(),
    )
    .unwrap();
    let checked = client.invoke(&check, WAIT).unwrap();
    assert!(checked.ok, "the cancelled step kept running: {checked:?}");
}

/// Waits, within the socket's read timeout, until `stream` has a byte to read, and reads none.
#[expect(
    unsafe_code,
    reason = "test: std's UnixStream::peek is unstable; recv with MSG_PEEK through libc"
)]
fn peek(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let mut byte = 0u8;
    // SAFETY: the pointer and length describe one live byte, and the socket outlives the call.
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK,
        )
    };
    n == 1
}

/// A v2 session opened by hand, for a client that misbehaves.
fn raw_session(socket: &Path, user: &str) -> Result<UnixStream, String> {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = stream.try_clone().unwrap();
    MuxClient::handshake(
        &mut reader,
        &mut stream,
        &MuxClient::session_request(user, ""),
    )
    .map(|_| stream)
    .map_err(|e| e.to_string())
}

fn exec(root: &Path, script: &str) -> ExecRequest {
    let json = format!(
        r#"{{"root":{:?},"argv":["sh","-c",{script:?}]}}"#,
        root.display()
    );
    ExecRequest::from_json(json.as_bytes()).unwrap()
}

#[test]
fn a_session_needs_a_user_that_is_not_root() {
    let Some(agent) = start("users") else { return };
    let empty = raw_session(&agent.socket, "").unwrap_err();
    assert!(empty.contains("explicit user"), "{empty}");
    let root = raw_session(&agent.socket, "root").unwrap_err();
    assert!(root.contains("root_refused"), "{root}");
}

#[test]
fn a_client_that_stops_reading_does_not_hold_up_other_sessions() {
    let Some(agent) = start("slow") else { return };
    let user = user();
    let root = agent.base.join("work");
    // Each reply is 1 MiB of NUL bytes, escaped to 6 MiB of JSON, that this client never reads.
    let mut stalled = raw_session(&agent.socket, &user).unwrap();
    let noisy = format!(
        r#"{{"root":{:?},"argv":["head","-c","1048576","/dev/zero"],"max_output_bytes":1048576}}"#,
        root.display()
    );
    for stream in 1..=8 {
        let call = v2::encode_call("exec.warm", "", noisy.as_bytes());
        v2::write_message(&mut stalled, stream, CALL, &call).unwrap();
    }
    // Once its replies have started to arrive, the relay is writing megabytes it will not take.
    assert!(peek(&stalled), "no reply reached the stalled client");
    // The other session shares the user's worker and its relay, and still gets every reply.
    let client =
        MuxClient::connect_unix(&agent.socket, &user, "", Duration::from_secs(10)).unwrap();
    for _ in 0..5 {
        let ran = client.invoke(&exec(&root, "true"), WAIT).unwrap();
        assert!(ran.ok, "{ran:?}");
    }
    drop(stalled);
}

#[test]
fn a_closed_session_cancels_its_calls_in_the_worker() {
    let Some(agent) = start("abandon") else {
        return;
    };
    let root = agent.base.join("work");
    let marker = root.join("abandoned");
    let client =
        MuxClient::connect_unix(&agent.socket, &user(), "", Duration::from_secs(10)).unwrap();
    let script = format!("sleep 1; touch {}", marker.display());
    let pending = client
        .start("exec.warm", "", &exec(&root, &script).encode())
        .unwrap();
    // The client goes away without cancelling: the agent cancels the call itself.
    drop(client);
    drop(pending);
    let other =
        MuxClient::connect_unix(&agent.socket, &user(), "", Duration::from_secs(10)).unwrap();
    let check = format!("sleep 2; test ! -e {}", marker.display());
    let checked = other.invoke(&exec(&root, &check), WAIT).unwrap();
    assert!(checked.ok, "the abandoned call kept running: {checked:?}");
}

#[test]
fn reusing_an_active_stream_ends_the_session() {
    let Some(agent) = start("reuse") else { return };
    let root = agent.base.join("work");
    let mut raw = raw_session(&agent.socket, &user()).unwrap();
    let slow = v2::encode_call("exec.warm", "", &exec(&root, "sleep 2").encode());
    v2::write_message(&mut raw, 7, CALL, &slow).unwrap();
    let ping = v2::encode_call("ping", "", b"{}");
    v2::write_message(&mut raw, 7, CALL, &ping).unwrap();
    // The agent closes the connection: no reply, not even the first call's, arrives on it.
    let mut frames = Vec::new();
    while let Ok((header, _)) = v2::read_frame(&mut raw) {
        frames.push(header);
    }
    assert!(frames.is_empty(), "{frames:?}");
}

#[test]
fn warm_exec_reuses_worker_caches_path_honors_clean_env_and_runs_steps() {
    let Some(agent) = start("warm-tc") else {
        return;
    };
    let client =
        MuxClient::connect_unix(&agent.socket, &user(), "", Duration::from_secs(10)).unwrap();
    let root = agent.base.join("work");

    // Two consecutive warm calls share the exact same persistent user worker process.
    let first = client
        .invoke(&exec(&root, "printf '%s' \"$PPID\""), WAIT)
        .unwrap();
    let second = client
        .invoke(&exec(&root, "printf '%s' \"$PPID\""), WAIT)
        .unwrap();
    assert!(first.ok && second.ok);
    assert_eq!(first.steps[0].stdout, second.steps[0].stdout);
    assert!(!first.steps[0].stdout.is_empty());

    // Multi-step execution with per-step directory, per-step env, and clean login defaults.
    let steps_json = format!(
        r#"{{
            "root": {root:?},
            "env": {{"REQ_VAR": "r1"}},
            "steps": [
                {{"argv": ["sh", "-c", "printf '%s|%s' \"$HOME\" \"$PATH\""]}},
                {{"argv": ["sh", "-c", "printf '%s|%s|%s' \"$(basename \"$PWD\")\" \"$REQ_VAR\" \"$STEP_VAR\""], "directory": "src", "env": {{"STEP_VAR": "s2"}}}},
                {{"argv": ["sh", "-c", "printf '%s' \"$PATH\""], "env": {{"SOMEWHERE_CLEAN_ENV": "1"}}}},
                {{"argv": ["sh", "-c", "printf '%s' \"$PATH\""], "env": {{"SOMEWHERE_CLEAN_ENV": "1", "PATH": "/custom/bin:/bin"}}}}
            ]
        }}"#,
        root = root.display()
    );
    let ran = client
        .invoke(
            &ExecRequest::from_json(steps_json.as_bytes()).unwrap(),
            WAIT,
        )
        .unwrap();
    assert!(ran.ok, "{ran:?}");
    assert_eq!(ran.steps.len(), 4);
    let (home, warm_path) = ran.steps[0].stdout.split_once('|').unwrap();
    assert!(home.starts_with('/'), "{home:?}");
    assert!(
        warm_path.starts_with(&format!("{home}/.local/bin:")),
        "{warm_path:?}"
    );
    assert_eq!(ran.steps[1].stdout, "src|r1|s2");
    assert_eq!(
        ran.steps[2].stdout,
        format!("{home}/.local/bin:/usr/local/bin:/usr/bin:/bin")
    );
    assert_eq!(ran.steps[3].stdout, "/custom/bin:/bin");
}

#[expect(
    unsafe_code,
    reason = "test: sends SIGTERM to verify clean forwarder shutdown"
)]
fn send_sigterm(pid: u32) {
    // SAFETY: kill takes integer pid and signal number; pid is a live child owned by this test.
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    assert_eq!(rc, 0, "SIGTERM failed");
}

fn open_fd_count(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .count()
}

#[test]
fn expose_local_unix_streams_bidirectionally_and_leaks_zero_fds() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};

    let base = std::env::temp_dir().join(format!("forge-expose-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let expose_sock = base.join("expose.sock");

    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_port = backend.local_addr().unwrap().port();
    let total_streams = 12usize;
    let server = std::thread::spawn(move || {
        let mut handlers = Vec::new();
        for _ in 0..total_streams {
            let (mut tcp, peer) = backend.accept().unwrap();
            assert!(peer.ip().is_loopback());
            handlers.push(std::thread::spawn(move || {
                let mut body = String::new();
                tcp.read_to_string(&mut body).unwrap();
                tcp.write_all(format!("echo:{body}").as_bytes()).unwrap();
                tcp.shutdown(Shutdown::Write).unwrap();
            }));
        }
        for h in handlers {
            h.join().unwrap();
        }
        // Drop the TCP listener so a subsequent probe tests backend-refused teardown.
        drop(backend);
    });

    let watch = watch_listener(&expose_sock);
    let mut child = Command::new(env!("CARGO_BIN_EXE_sw-guestd"))
        .arg("--expose-local-unix")
        .arg(format!("{}:{local_port}", expose_sock.display()))
        .spawn()
        .unwrap();
    let pid = child.id();

    wait_for_listener(&watch, &expose_sock);

    let idle_fds = open_fd_count(pid);

    // Run 12 concurrent bidirectional streams through the reverse forwarder.
    let clients: Vec<_> = (0..total_streams)
        .map(|i| {
            let sock = expose_sock.clone();
            std::thread::spawn(move || {
                let mut stream = UnixStream::connect(&sock).unwrap();
                stream.write_all(format!("msg-{i}").as_bytes()).unwrap();
                stream.shutdown(Shutdown::Write).unwrap();
                let mut reply = String::new();
                stream.read_to_string(&mut reply).unwrap();
                assert_eq!(reply, format!("echo:msg-{i}"));
            })
        })
        .collect();
    for client in clients {
        client.join().unwrap();
    }
    server.join().unwrap();

    // Backend is now closed: a new connection must close cleanly without leaking FDs.
    let mut refused = UnixStream::connect(&expose_sock).unwrap();
    let mut empty = Vec::new();
    refused.read_to_end(&mut empty).unwrap();
    assert!(empty.is_empty());
    drop(refused);

    // Wait for stream threads to exit and verify zero FD leaks in the forwarder process.
    // ast-grep-ignore: no-real-time-in-test-files -- debt(time): waits for stream teardown in child process
    let settle = Instant::now() + Duration::from_secs(5);
    while open_fd_count(pid) != idle_fds {
        // ast-grep-ignore: no-real-time-in-test-files -- debt(time): waits for stream teardown in child process
        let now = Instant::now();
        assert!(
            now < settle,
            "FD leak: idle={idle_fds}, now={}",
            open_fd_count(pid)
        );
        // ast-grep-ignore: no-real-time-in-test-files -- debt(time): waits for stream teardown in child process
        std::thread::sleep(Duration::from_millis(10));
    }

    // SIGTERM stops the forwarder cleanly with exit status 0.
    send_sigterm(pid);
    let status = child.wait().unwrap();
    assert!(status.success(), "expected clean exit on SIGTERM: {status}");
    let _ = std::fs::remove_dir_all(&base);
}

#[expect(
    unsafe_code,
    reason = "test: kill(pid, 0) probes whether a step process escaped shutdown"
)]
fn pid_alive(pid: i32) -> bool {
    // On Linux, `kill(pid, 0)` still returns 0 for an already-killed zombie (`State: Z` or `X`)
    // waiting asynchronously for PID 1 / a subreaper to reap it after its pipes closed.
    if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status"))
        && status
            .lines()
            .any(|line| line.starts_with("State:\tZ") || line.starts_with("State:\tX"))
    {
        return false;
    }
    // SAFETY: kill with signal 0 performs only existence/permission checks.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[expect(
    unsafe_code,
    reason = "test: pidfd_open + poll waits for the kernel to finish tearing down a SIGKILL'd process"
)]
fn wait_pid_dead(pid: i32) -> bool {
    if !pid_alive(pid) {
        return true;
    }
    // SAFETY: pidfd_open takes a pid and flags (0) and returns a new owned fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
    if fd < 0 {
        return !pid_alive(pid);
    }
    // SAFETY: fd >= 0 is a freshly created owned pidfd from pidfd_open.
    let owned = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    let mut ready = [PollFd::new(&owned, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let _ = poll(&mut ready, Some(&timeout));
    !pid_alive(pid)
}

fn wait_for_close_write(watch: &OwnedFd, target: &Path) {
    let file = target.file_name().unwrap().as_bytes();
    let mut ready = [PollFd::new(watch, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    let mut buffer = [MaybeUninit::uninit(); 512];
    loop {
        assert_eq!(
            poll(&mut ready, Some(&timeout)).unwrap(),
            1,
            "timed out waiting for {target:?}"
        );
        let mut events = inotify::Reader::new(watch, &mut buffer);
        while let Ok(event) = events.next() {
            if event
                .file_name()
                .is_some_and(|name| name.to_bytes() == file)
            {
                return;
            }
        }
    }
}

#[test]
fn agent_sigterm_escalates_stubborn_v2_step_to_sigkill_with_zero_orphans() {
    let Some(mut agent) = start("sigterm-v2-escalate") else {
        return;
    };
    let work = agent.base.join("work");
    let step_pid_file = work.join("step.pid");
    let child_pid_file = work.join("child.pid");
    let term_seen_file = work.join("term.seen");
    let script = format!(
        "trap 'echo got-term > \"{}\"' TERM; \
         echo $$ > '{}'; \
         sh -c \"trap '' TERM; echo \\$\\$ > '{}'; exec sleep 60\" & \
         child=$!; \
         while kill -0 \"$child\" 2>/dev/null; do wait \"$child\"; done",
        term_seen_file.display(),
        step_pid_file.display(),
        child_pid_file.display(),
    );

    let watch = inotify::init(inotify::CreateFlags::CLOEXEC | inotify::CreateFlags::NONBLOCK)
        .expect("create step watch");
    inotify::add_watch(&watch, &work, inotify::WatchFlags::CLOSE_WRITE)
        .expect("watch work directory");

    let stream = UnixStream::connect(&agent.socket).unwrap();
    let mut reader = stream.try_clone().unwrap();
    let mut writer = stream.try_clone().unwrap();
    let ready = MuxClient::handshake(
        &mut reader,
        &mut writer,
        &MuxClient::session_request(&user(), ""),
    )
    .unwrap();
    let client = MuxClient::from_parts(
        reader,
        writer,
        ready,
        Some(Box::new(move || {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        })),
    )
    .unwrap();

    let req = exec(&work, &script);
    let _in_flight = client.start("exec.warm", "", &req.encode()).unwrap();

    // Wait via inotify for `child.pid` to be written and closed — guaranteed to happen only after
    // both `step.pid` is written AND the grandchild has installed `trap '' TERM`.
    wait_for_close_write(&watch, &child_pid_file);
    let step_pid: i32 = std::fs::read_to_string(&step_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let child_pid: i32 = std::fs::read_to_string(&child_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(step_pid > 1 && child_pid > 1);
    assert!(
        pid_alive(step_pid),
        "step shell should be alive before SIGTERM"
    );
    assert!(
        pid_alive(child_pid),
        "step grandchild should be alive before SIGTERM"
    );

    // Send SIGTERM to sw-guestd and wait for clean exit: it must deliver SIGTERM, wait through
    // the grace window (letting the trap handler flush `term.seen`), escalate the stubborn v2 step
    // process group to SIGKILL, and reap it before exiting.
    send_sigterm(agent.child.id());
    let status = agent.child.wait().unwrap();
    assert!(status.success(), "expected clean exit on SIGTERM: {status}");
    assert_eq!(
        std::fs::read_to_string(&term_seen_file)
            .expect("SIGTERM grace window must let trap handler flush term.seen")
            .trim(),
        "got-term"
    );
    assert!(
        wait_pid_dead(step_pid),
        "stubborn v2 step (pid {step_pid}) survived agent SIGTERM"
    );
    assert!(
        wait_pid_dead(child_pid),
        "trap '' TERM v2 step grandchild (pid {child_pid}) survived agent SIGTERM as orphan"
    );
    drop(client);
}

#[test]
fn listen_unix_unlinks_socket_on_clean_exit_allowing_immediate_restart() {
    let Some(mut first) = start("unix-unlink") else {
        return;
    };
    let socket = first.socket.clone();
    let work = first.base.join("work");
    assert!(socket.exists(), "listener socket must exist while running");

    let ping = v1(
        &socket,
        &Request {
            protocol: 1,
            method: "ping".into(),
            ..Request::default()
        },
    );
    assert_eq!(ping.len(), 1);
    assert_eq!(ping[0].0, READY);

    // SIGTERM stops the first agent cleanly and unlinks the Unix socket path.
    send_sigterm(first.child.id());
    let status = first.child.wait().unwrap();
    assert!(status.success(), "expected clean exit on SIGTERM: {status}");
    assert!(
        !socket.exists(),
        "--listen-unix socket {socket:?} must be unlinked on clean exit"
    );

    // Immediately restart sw-guestd on the exact same socket path without manual unlink.
    let watch = watch_listener(&socket);
    let mut second = Command::new(env!("CARGO_BIN_EXE_sw-guestd"))
        .arg("--listen-unix")
        .arg(&socket)
        .arg("--allow-root")
        .arg(&work)
        .spawn()
        .unwrap();
    wait_for_listener(&watch, &socket);

    let ping2 = v1(
        &socket,
        &Request {
            protocol: 1,
            method: "ping".into(),
            ..Request::default()
        },
    );
    assert_eq!(ping2.len(), 1);
    assert_eq!(ping2[0].0, READY);

    send_sigterm(second.id());
    let status2 = second.wait().unwrap();
    assert!(status2.success(), "second agent clean exit: {status2}");
    assert!(
        !socket.exists(),
        "second agent must also unlink {socket:?} on clean exit"
    );
}

#[test]
fn v2_session_relays_all_transfer_and_cas_methods_end_to_end() {
    let Some(agent) = start("v2-transfer-cas") else {
        return;
    };
    let user = user();
    let client =
        MuxClient::connect_unix(&agent.socket, &user, "", Duration::from_secs(10)).unwrap();
    for cap in [
        "transfer.stat",
        "transfer.read",
        "transfer.stage_write",
        "transfer.commit",
        "transfer.abort",
        "cas.manifest",
        "cas.missing",
        "cas.put",
        "cas.apply",
        v2::CAP_FS_BINARY_V1,
    ] {
        assert!(client.supports(cap), "READY must advertise {cap}");
    }
    let root = agent.base.join("work").to_str().unwrap().to_owned();
    let payload = b"\x00hello-v2-transfer-and-cas\xff";
    let digest = sha256::tagged(payload)
        .trim_start_matches("sha256:")
        .to_owned();

    // 1. transfer.stage_write + transfer.commit + transfer.stat + transfer.read
    let sw = client
        .invoke(
            &TransferStageWriteReq {
                root: root.clone(),
                stage_id: "st_e2e".into(),
                path: "bin/app.dat".into(),
                offset: 0,
                data_b64: b64::encode(payload),
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(sw.bytes_written, payload.len() as u64);

    let committed = client
        .invoke(
            &TransferCommitReq {
                root: root.clone(),
                stage_id: "st_e2e".into(),
                path: "bin/app.dat".into(),
                expected_size: payload.len() as u64,
                expected_sha256: digest.clone(),
                mode: 0o755,
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(committed.sha256, digest);
    assert_eq!(committed.mode, 0o755);

    let st = client
        .invoke(
            &TransferStatReq {
                root: root.clone(),
                path: "bin/app.dat".into(),
            },
            WAIT,
        )
        .unwrap();
    assert!(st.exists);
    assert_eq!(st.sha256.as_deref(), Some(digest.as_str()));

    let rd = client
        .invoke(
            &TransferReadReq {
                root: root.clone(),
                path: "bin/app.dat".into(),
                offset: 0,
                length: 4096,
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(b64::decode(&rd.data_b64).unwrap(), payload);
    assert!(rd.eof);

    // 2. transfer.abort removes an uncommitted stage cleanly
    client
        .invoke(
            &TransferStageWriteReq {
                root: root.clone(),
                stage_id: "st_abort".into(),
                path: "bin/unused.dat".into(),
                offset: 0,
                data_b64: b64::encode(b"discard"),
            },
            WAIT,
        )
        .unwrap();
    let aborted = client
        .invoke(
            &TransferAbortReq {
                root: root.clone(),
                stage_id: "st_abort".into(),
                path: "bin/unused.dat".into(),
            },
            WAIT,
        )
        .unwrap();
    assert!(aborted.removed);

    // 3. cas.manifest refuses symlink src/escape in work, then succeeds after removing it
    let symlink_err = client
        .invoke(
            &CasManifestReq {
                root: root.clone(),
                max_entries: 100,
                chunk_size: 4096,
            },
            WAIT,
        )
        .unwrap_err();
    assert!(
        format!("{symlink_err:?}").contains("unsupported_entry"),
        "expected symlink refusal in cas.manifest, got {symlink_err:?}"
    );
    std::fs::remove_file(agent.base.join("work/src/escape")).unwrap();

    let manifest = client
        .invoke(
            &CasManifestReq {
                root: root.clone(),
                max_entries: 100,
                chunk_size: 4096,
            },
            WAIT,
        )
        .unwrap();
    assert!(manifest.entries.iter().any(|e| e.path == "bin/app.dat"));

    let nonce = {
        use std::hash::{BuildHasher as _, Hasher as _};
        let s1 = std::collections::hash_map::RandomState::new();
        let s2 = std::collections::hash_map::RandomState::new();
        (u128::from(s1.build_hasher().finish()) << 64) | u128::from(s2.build_hasher().finish())
    };
    let cas_data = format!(
        "cas-payload-over-real-v2-session-{}-{nonce}",
        std::process::id()
    )
    .into_bytes();
    let cas_sha = sha256::tagged(&cas_data)
        .trim_start_matches("sha256:")
        .to_owned();
    let missing = client
        .invoke(
            &CasMissingReq {
                root: root.clone(),
                digests: vec![cas_sha.clone()],
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(missing.missing, vec![cas_sha.clone()]);

    let put = client
        .invoke(
            &CasPutReq {
                root: root.clone(),
                digest: cas_sha.clone(),
                data_b64: b64::encode(&cas_data),
            },
            WAIT,
        )
        .unwrap();
    assert!(put.stored);

    let applied = client
        .invoke(
            &CasApplyReq {
                root,
                files: vec![CasApplyFile {
                    path: "cas/new.txt".into(),
                    size: cas_data.len() as u64,
                    mode: 0o644,
                    sha256: cas_sha.clone(),
                    chunks: vec![cas_sha],
                    base_sha256: None,
                }],
                deletes: vec![],
                conflict_policy: "fail".into(),
            },
            WAIT,
        )
        .unwrap();
    assert!(applied.applied);
    assert_eq!(applied.written, 1);
    assert_eq!(
        std::fs::read(agent.base.join("work/cas/new.txt")).unwrap(),
        cas_data.as_slice()
    );
}

struct CountingRead<R> {
    inner: R,
    bytes: Arc<std::sync::atomic::AtomicU64>,
}

impl<R: std::io::Read> std::io::Read for CountingRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }
}

struct CountingWrite<W> {
    inner: W,
    bytes: Arc<std::sync::atomic::AtomicU64>,
}

impl<W: std::io::Write> std::io::Write for CountingWrite<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn connect_counting(
    socket: &Path,
    user: &str,
    allow_binary: bool,
) -> (
    MuxClient,
    Arc<std::sync::atomic::AtomicU64>,
    Arc<std::sync::atomic::AtomicU64>,
) {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = stream.try_clone().unwrap();
    let mut ready = MuxClient::handshake(
        &mut reader,
        &mut stream,
        &MuxClient::session_request(user, ""),
    )
    .unwrap();
    if !allow_binary {
        ready.capabilities.retain(|c| c != v2::CAP_FS_BINARY_V1);
    }
    stream.set_read_timeout(None).unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let closer = stream.try_clone().unwrap();
    let rx = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let tx = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let client = MuxClient::from_parts(
        CountingRead {
            inner: reader,
            bytes: Arc::clone(&rx),
        },
        CountingWrite {
            inner: stream,
            bytes: Arc::clone(&tx),
        },
        ready,
        Some(Box::new(move || {
            let _ = closer.shutdown(std::net::Shutdown::Both);
        })),
    )
    .unwrap();
    (client, tx, rx)
}

#[test]
fn v2_session_binary_transfer_and_cas_end_to_end_and_json_fallback() {
    let Some(agent) = start("v2-binary-fs") else {
        return;
    };
    let user = user();
    let root = agent.base.join("work").to_str().unwrap().to_owned();

    // 1. Binary path with fs.binary.v1 advertised
    let (bin_client, bin_tx, bin_rx) = connect_counting(&agent.socket, &user, true);
    assert!(bin_client.supports(v2::CAP_FS_BINARY_V1));

    // Empty 0-byte transfer round-trip over binary frames
    let empty_sha = sha256::tagged(b"").trim_start_matches("sha256:").to_owned();
    let sw0 = bin_client
        .transfer_stage_write(&root, "bin/empty.dat", "st_empty", 0, b"", WAIT)
        .unwrap();
    assert_eq!(sw0.bytes_written, 0);
    assert_eq!(sw0.chunk_sha256, empty_sha);
    bin_client
        .invoke(
            &TransferCommitReq {
                root: root.clone(),
                stage_id: "st_empty".into(),
                path: "bin/empty.dat".into(),
                expected_size: 0,
                expected_sha256: empty_sha.clone(),
                mode: 0o600,
            },
            WAIT,
        )
        .unwrap();
    let rd0 = bin_client
        .transfer_read(&root, "bin/empty.dat", 0, 1024, WAIT)
        .unwrap();
    assert!(rd0.data.is_empty());
    assert!(rd0.eof);
    assert_eq!(rd0.chunk_sha256, empty_sha);

    // Multi-chunk binary payload containing every byte value 0x00..=0xFF
    let payload: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
    let full_sha = sha256::tagged(&payload)
        .trim_start_matches("sha256:")
        .to_owned();
    let split = 131_072usize;
    let w1 = bin_client
        .transfer_stage_write(&root, "bin/blob.dat", "st_blob", 0, &payload[..split], WAIT)
        .unwrap();
    assert_eq!(w1.bytes_written, split as u64);
    let w2 = bin_client
        .transfer_stage_write(
            &root,
            "bin/blob.dat",
            "st_blob",
            split as u64,
            &payload[split..],
            WAIT,
        )
        .unwrap();
    assert_eq!(w2.bytes_written, (payload.len() - split) as u64);
    let committed = bin_client
        .invoke(
            &TransferCommitReq {
                root: root.clone(),
                stage_id: "st_blob".into(),
                path: "bin/blob.dat".into(),
                expected_size: payload.len() as u64,
                expected_sha256: full_sha.clone(),
                mode: 0o644,
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(committed.sha256, full_sha);

    let r1 = bin_client
        .transfer_read(&root, "bin/blob.dat", 0, 200_000, WAIT)
        .unwrap();
    assert!(!r1.eof);
    let r2 = bin_client
        .transfer_read(&root, "bin/blob.dat", 200_000, 200_000, WAIT)
        .unwrap();
    assert!(r2.eof);
    let mut got = r1.data;
    got.extend_from_slice(&r2.data);
    assert_eq!(got, payload);
    assert!(bin_tx.load(std::sync::atomic::Ordering::Relaxed) > payload.len() as u64);
    assert!(bin_rx.load(std::sync::atomic::Ordering::Relaxed) > payload.len() as u64);

    let nonce = {
        use std::hash::{BuildHasher as _, Hasher as _};
        let s1 = std::collections::hash_map::RandomState::new();
        let s2 = std::collections::hash_map::RandomState::new();
        ((u128::from(s1.build_hasher().finish()) << 64) | u128::from(s2.build_hasher().finish()))
            .to_le_bytes()
    };

    // Binary cas.put + apply + digest mismatch rejection
    let mut cas_bytes: Vec<u8> = (0..=255u8).cycle().take(65_537).collect();
    cas_bytes[..16].copy_from_slice(&nonce);
    let cas_sha = sha256::tagged(&cas_bytes)
        .trim_start_matches("sha256:")
        .to_owned();
    let put_ok = bin_client
        .cas_put(&root, &cas_sha, &cas_bytes, WAIT)
        .unwrap();
    assert!(put_ok.stored);
    assert_eq!(put_ok.size, cas_bytes.len() as u64);
    let put_dup = bin_client
        .cas_put(&root, &cas_sha, &cas_bytes, WAIT)
        .unwrap();
    assert!(!put_dup.stored);

    let mismatch = bin_client
        .cas_put(&root, &"0".repeat(64), b"tampered", WAIT)
        .unwrap_err();
    assert!(
        matches!(mismatch, CallError::Failure(ref f) if f.code == "digest_mismatch"),
        "expected digest_mismatch, got {mismatch:?}"
    );

    // Invalid CALL_BIN usages rejected cleanly
    let ping_bin = bin_client
        .call_binary("ping", "", b"{}", b"", WAIT)
        .unwrap_err();
    assert!(
        matches!(ping_bin, CallError::Failure(ref f) if f.code == "invalid_call"),
        "expected invalid_call for binary ping, got {ping_bin:?}"
    );
    let stat_bin = bin_client
        .call_binary("fs.stat", "", b"{}", b"x", WAIT)
        .unwrap_err();
    assert!(
        matches!(stat_bin, CallError::Failure(ref f) if f.code == "unknown_method"),
        "expected unknown_method for binary fs.stat, got {stat_bin:?}"
    );
    let read_extra = bin_client
        .call_binary(
            "transfer.read",
            "",
            &TransferReadReq {
                root: root.clone(),
                path: "bin/blob.dat".into(),
                offset: 0,
                length: 16,
            }
            .encode(),
            b"unexpected",
            WAIT,
        )
        .unwrap_err();
    assert!(
        matches!(read_extra, CallError::Failure(ref f) if f.code == "invalid_params"),
        "expected invalid_params for transfer.read with request raw bytes, got {read_extra:?}"
    );

    // 2. Fallback path: older peer without fs.binary.v1 still works via JSON data_b64
    let (json_client, json_tx, json_rx) = connect_counting(&agent.socket, &user, false);
    assert!(!json_client.supports(v2::CAP_FS_BINARY_V1));

    let mut fb_data: Vec<u8> = (3..=255u8).cycle().take(100_000).collect();
    fb_data[..16].copy_from_slice(&nonce);
    fb_data[16] ^= 0xff;
    let fb_sha = sha256::tagged(&fb_data)
        .trim_start_matches("sha256:")
        .to_owned();
    let fb_sw = json_client
        .transfer_stage_write(&root, "fb/data.bin", "st_fb", 0, &fb_data, WAIT)
        .unwrap();
    assert_eq!(fb_sw.bytes_written, fb_data.len() as u64);
    json_client
        .invoke(
            &TransferCommitReq {
                root: root.clone(),
                stage_id: "st_fb".into(),
                path: "fb/data.bin".into(),
                expected_size: fb_data.len() as u64,
                expected_sha256: fb_sha.clone(),
                mode: 0o644,
            },
            WAIT,
        )
        .unwrap();
    let fb_rd = json_client
        .transfer_read(&root, "fb/data.bin", 0, 200_000, WAIT)
        .unwrap();
    assert_eq!(fb_rd.data, fb_data);
    assert!(fb_rd.eof);
    let fb_cas = json_client.cas_put(&root, &fb_sha, &fb_data, WAIT).unwrap();
    assert!(fb_cas.stored);
    // JSON data_b64 inflates wire bytes by ~33%+ relative to raw payload.
    assert!(
        json_tx.load(std::sync::atomic::Ordering::Relaxed) > (fb_data.len() * 2 * 4) as u64 / 3
    );
    assert!(json_rx.load(std::sync::atomic::Ordering::Relaxed) > (fb_data.len() * 4) as u64 / 3);
}

#[test]
#[ignore = "opt-in benchmark: run explicitly with --ignored --nocapture"]
fn v2_session_benchmark_binary_vs_json_16mib() {
    let Some(agent) = start("v2-bench-16mib") else {
        return;
    };
    let user = user();
    let root = agent.base.join("work").to_str().unwrap().to_owned();
    let chunks = 64usize;
    let chunk_size = 256 * 1024usize;
    let total_bytes = (chunks * chunk_size) as u64;
    let total_mib = total_bytes as f64 / (1024.0 * 1024.0);

    // Build 64 distinct 256 KiB chunks with a per-run nonce so cas.put writes every chunk instead
    // of deduplicating against previous runs in ~/.cache/sw-cas.
    let run_nonce = {
        use std::hash::{BuildHasher as _, Hasher as _};
        let s1 = std::collections::hash_map::RandomState::new();
        let s2 = std::collections::hash_map::RandomState::new();
        ((u128::from(s1.build_hasher().finish()) << 64) | u128::from(s2.build_hasher().finish()))
            .to_le_bytes()
    };
    let mut cas_chunks: Vec<(String, Vec<u8>)> = Vec::with_capacity(chunks);
    for i in 0..chunks {
        let mut buf: Vec<u8> = (0..chunk_size)
            .map(|j| ((i * 31 + j * 17) & 0xff) as u8)
            .collect();
        buf[..16].copy_from_slice(&run_nonce);
        buf[16] = i as u8;
        let digest = sha256::tagged(&buf)
            .trim_start_matches("sha256:")
            .to_owned();
        cas_chunks.push((digest, buf));
    }

    let bench_mode = |allow_binary: bool, label: &str, stage_id: &str, path: &str, cas_salt: u8| {
        let (client, tx, rx) = connect_counting(&agent.socket, &user, allow_binary);
        let reset = || {
            tx.store(0, std::sync::atomic::Ordering::Relaxed);
            rx.store(0, std::sync::atomic::Ordering::Relaxed);
        };

        // transfer.stage_write (16 MiB)
        reset();
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): measures real Unix socket transfer benchmark
        let t0 = Instant::now();
        for (i, (_, data)) in cas_chunks.iter().enumerate() {
            let offset = (i * chunk_size) as u64;
            client
                .transfer_stage_write(&root, path, stage_id, offset, data, WAIT)
                .unwrap();
        }
        let sw_dt = t0.elapsed();
        let sw_tx = tx.load(std::sync::atomic::Ordering::Relaxed);

        let full_hash = {
            let mut h = sha256::Sha256::new();
            for (_, data) in &cas_chunks {
                h.update(data);
            }
            let raw = h.finish();
            let mut out = String::with_capacity(64);
            for b in raw {
                out.push_str(&format!("{b:02x}"));
            }
            out
        };
        client
            .invoke(
                &TransferCommitReq {
                    root: root.clone(),
                    stage_id: stage_id.into(),
                    path: path.into(),
                    expected_size: total_bytes,
                    expected_sha256: full_hash,
                    mode: 0o644,
                },
                WAIT,
            )
            .unwrap();

        // transfer.read (16 MiB)
        reset();
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): measures real Unix socket transfer benchmark
        let t1 = Instant::now();
        for i in 0..chunks {
            let offset = (i * chunk_size) as u64;
            let r = client
                .transfer_read(&root, path, offset, chunk_size as u64, WAIT)
                .unwrap();
            assert_eq!(r.data.len(), chunk_size);
        }
        let rd_dt = t1.elapsed();
        let rd_rx = rx.load(std::sync::atomic::Ordering::Relaxed);

        // cas.put (16 MiB unique chunks per mode; clean up the benchmark's chunks afterwards so
        // the account's real ~/.cache/sw-cas is not polluted).
        let salted: Vec<(String, Vec<u8>)> = cas_chunks
            .iter()
            .map(|(_, data)| {
                let mut copy = data.clone();
                copy[17] ^= cas_salt;
                let d = sha256::tagged(&copy)
                    .trim_start_matches("sha256:")
                    .to_owned();
                (d, copy)
            })
            .collect();
        reset();
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): measures real Unix socket transfer benchmark
        let t2 = Instant::now();
        for (digest, data) in &salted {
            let p = client.cas_put(&root, digest, data, WAIT).unwrap();
            assert!(p.stored);
        }
        let cas_dt = t2.elapsed();
        let cas_tx = tx.load(std::sync::atomic::Ordering::Relaxed);
        let cas_root = PathBuf::from(std::env::var("HOME").expect("HOME set for benchmark"))
            .join(".cache/sw-cas");
        for (digest, _) in &salted {
            let chunk_path = cas_root.join(&digest[..2]).join(digest);
            std::fs::remove_file(&chunk_path)
                .unwrap_or_else(|e| panic!("cleanup benchmark CAS chunk {chunk_path:?}: {e}"));
        }

        eprintln!(
            "[bench {label}] stage_write: {sw_tx} B, {:.2} MiB/s ({:?}) | read: {rd_rx} B, {:.2} MiB/s ({:?}) | cas.put: {cas_tx} B, {:.2} MiB/s ({:?})",
            total_mib / sw_dt.as_secs_f64(),
            sw_dt,
            total_mib / rd_dt.as_secs_f64(),
            rd_dt,
            total_mib / cas_dt.as_secs_f64(),
            cas_dt,
        );
        ((sw_tx, sw_dt), (rd_rx, rd_dt), (cas_tx, cas_dt))
    };

    let (j_sw, j_rd, j_cas) = bench_mode(false, "json_b64", "st_json", "bench/json.bin", 0x11);
    let (b_sw, b_rd, b_cas) = bench_mode(true, "binary", "st_bin", "bench/bin.bin", 0x22);

    eprintln!(
        "[bench speedup] stage_write: {:.2}x ({:.1}% fewer TX bytes) | read: {:.2}x ({:.1}% fewer RX bytes) | cas.put: {:.2}x ({:.1}% fewer TX bytes)",
        j_sw.1.as_secs_f64() / b_sw.1.as_secs_f64(),
        (1.0 - b_sw.0 as f64 / j_sw.0 as f64) * 100.0,
        j_rd.1.as_secs_f64() / b_rd.1.as_secs_f64(),
        (1.0 - b_rd.0 as f64 / j_rd.0 as f64) * 100.0,
        j_cas.1.as_secs_f64() / b_cas.1.as_secs_f64(),
        (1.0 - b_cas.0 as f64 / j_cas.0 as f64) * 100.0,
    );

    assert!(
        b_sw.0 < j_sw.0,
        "binary stage_write must send fewer wire bytes"
    );
    assert!(b_rd.0 < j_rd.0, "binary read must receive fewer wire bytes");
    assert!(
        b_cas.0 < j_cas.0,
        "binary cas.put must send fewer wire bytes"
    );
}
