#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use serde_json::{Value, json};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;

struct Bridge {
    child: Child,
    _home: TempDir,
    dir: PathBuf,
    state: PathBuf,
    ready: PathBuf,
    ctrl: PathBuf,
}

fn eventually(mut condition: impl FnMut() -> bool) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        std::thread::park_timeout(Duration::from_millis(5));
    }
    panic!("guest state did not converge");
}

impl Bridge {
    fn start_with_state(
        controller: &str,
        custom_ctrl: bool,
        setup: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<Self> {
        let home = tempfile::tempdir()?;
        let dir = home.path().join(".local/state/sw-android");
        fs::create_dir_all(&dir)?;
        let state = home.path().join("emulators.json");
        fs::write(
            &state,
            json!([{
                "serial": "emulator-5554",
                "platform": "android",
                "state": "ready",
                "boot_id": "boot1",
                "controller": controller,
                "app_package": "test.app",
            }])
            .to_string(),
        )?;
        setup(&dir)?;
        let ready = home.path().join("ready");
        let ctrl = if custom_ctrl {
            home.path().join("custom.ctrl.sock")
        } else {
            dir.join("bridge.ctrl.sock")
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sw-emu-bridge"));
        cmd.env_clear()
            .env("HOME", home.path())
            .env("PATH", home.path())
            .args(["--synthetic", "--listen", "127.0.0.1:0", "--state-file"])
            .arg(&state)
            .arg("--ready-file")
            .arg(&ready);
        if custom_ctrl {
            cmd.arg("--control-socket").arg(&ctrl);
        }
        let bridge = Self {
            child: cmd.spawn()?,
            _home: home,
            dir,
            state,
            ready,
            ctrl,
        };
        eventually(|| bridge.ready.is_file() && bridge.ctrl.exists());
        Ok(bridge)
    }

    fn start(custom_ctrl: bool) -> io::Result<Self> {
        Self::start_with_state("agent", custom_ctrl, |_| Ok(()))
    }

    fn connect(&self, mode: u8, boot: &str, status: u8) -> io::Result<TcpStream> {
        let mut socket = TcpStream::connect(fs::read_to_string(&self.ready)?)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_nodelay(true)?;
        socket.write_all(b"SWEM\x01")?;
        socket.write_all(&[mode, 0, boot.len() as u8])?;
        socket.write_all(boot.as_bytes())?;
        let mut reply = [0; 12];
        socket.read_exact(&mut reply)?;
        assert_eq!(&reply[..5], b"SWEM\x01");
        assert_eq!(reply[5], status);
        if status == 0 {
            assert_eq!(reply[6..], [mode, 1, 4, 56, 7, 128]);
        } else {
            assert_eq!(reply[6], 0);
            assert_eq!(socket.read(&mut [0])?, 0);
        }
        Ok(socket)
    }

    fn ctl_raw(&self, json_line: &str) -> io::Result<Output> {
        Command::new(env!("CARGO_BIN_EXE_sw-emu-bridge"))
            .arg("ctl")
            .arg(&self.ctrl)
            .arg(json_line)
            .output()
    }

    fn ctl_ok(&self, cmd: &Value) -> io::Result<Value> {
        let out = self.ctl_raw(&cmd.to_string())?;
        assert!(
            out.status.success(),
            "ctl failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
        assert_eq!(v["ok"], true, "{v}");
        Ok(v)
    }

    fn wait_eof(&self, mut socket: TcpStream) {
        let mut buf = [0u8; 4096];
        for _ in 0..200 {
            match socket.read(&mut buf) {
                Ok(0) => return,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    return;
                }
                Err(e) => panic!("unexpected read error waiting for EOF: {e}"),
                Ok(_) => {}
            }
        }
        panic!("socket stayed open after revocation");
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct TestHttpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TestHttpServer {
    fn start(hits: Arc<AtomicUsize>) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = std::thread::Builder::new().spawn(move || {
            std::thread::scope(|scope| {
                while let Ok((mut stream, _)) = listener.accept() {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let hits = Arc::clone(&hits);
                    let conn_stop = Arc::clone(&stop_flag);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                    let _ = stream.set_nodelay(true);
                    scope.spawn(move || {
                        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                        loop {
                            let mut line = String::new();
                            loop {
                                if conn_stop.load(Ordering::Acquire) {
                                    return;
                                }
                                line.clear();
                                match reader.read_line(&mut line) {
                                    Ok(0) => return,
                                    Err(e)
                                        if matches!(
                                            e.kind(),
                                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => return,
                                    Ok(_) => {
                                        if line == "\r\n" || line == "\n" {
                                            break;
                                        }
                                    }
                                }
                            }
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let body = format!("ok-{n}");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                body.len()
                            );
                            if stream.write_all(resp.as_bytes()).is_err() {
                                return;
                            }
                            let _ = stream.flush();
                        }
                    });
                }
            });
        })?;
        Ok(Self {
            port,
            stop,
            handle: Some(handle),
        })
    }

    fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn http_get_keepalive(stream: &mut TcpStream) -> io::Result<String> {
    stream.write_all(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")?;
    stream.flush()?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut status = String::new();
    let n = reader.read_line(&mut status)?;
    if n == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    let mut content_len = 0usize;
    loop {
        let mut header = String::new();
        let n = reader.read_line(&mut header)?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if header == "\r\n" || header == "\n" {
            break;
        }
        if let Some(val) = header.to_ascii_lowercase().strip_prefix("content-length:") {
            content_len = val.trim().parse().expect("content length");
        }
    }
    let mut body = vec![0u8; content_len];
    reader.read_exact(&mut body)?;
    Ok(format!("{}{}", status, String::from_utf8_lossy(&body)))
}

#[test]
fn control_socket_permissions_and_bad_commands() -> io::Result<()> {
    let b = Bridge::start(true)?;
    let mode = fs::metadata(&b.ctrl)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    for bad in [
        "not-json",
        "{}",
        r#"{"cmd":"nope"}"#,
        r#"{"cmd":"route_revoke"}"#,
    ] {
        let out = b.ctl_raw(bad)?;
        assert!(!out.status.success(), "expected failure for {bad}");
        let v: Value = serde_json::from_slice(&out.stdout).expect("json error");
        assert_eq!(v["ok"], false);
        assert!(!out.stderr.is_empty());
    }
    Ok(())
}

#[test]
fn route_add_keepalive_revoke_aborts_open_stream_with_zero_backend_hits() -> io::Result<()> {
    let b = Bridge::start(true)?;
    let hits = Arc::new(AtomicUsize::new(0));
    let backend = TestHttpServer::start(Arc::clone(&hits))?;
    let local_port = backend.port();
    let added = b.ctl_ok(&json!({
        "cmd": "route_add",
        "remote_port": 18080,
        "local_port": local_port,
        "boot_id": "boot1",
        "owner": "session-a",
    }))?;
    let relay_port = added["relay_port"].as_u64().expect("relay_port") as u16;
    assert!(relay_port > 0);

    // Idempotent route_add returns identical relay_port.
    let added_again = b.ctl_ok(&json!({
        "cmd": "route_add",
        "remote_port": 18080,
        "local_port": local_port,
        "boot_id": "boot1",
        "owner": "session-a",
    }))?;
    assert_eq!(added_again["relay_port"], relay_port);

    // Conflicting route_add fails.
    let conflict = b.ctl_raw(
        &json!({
            "cmd": "route_add",
            "remote_port": 18080,
            "local_port": local_port,
            "boot_id": "boot1",
            "owner": "other-owner",
        })
        .to_string(),
    )?;
    assert!(!conflict.status.success());

    // Open keep-alive HTTP/1.1 connection through relay_port.
    let mut client = TcpStream::connect(("127.0.0.1", relay_port))?;
    client.set_read_timeout(Some(Duration::from_secs(2)))?;
    client.set_nodelay(true)?;
    let resp1 = http_get_keepalive(&mut client)?;
    assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "{resp1}");
    assert!(resp1.ends_with("ok-1"), "{resp1}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Revoke via `sw-emu-bridge ctl`.
    let revoked = b.ctl_ok(&json!({
        "cmd": "route_revoke",
        "remote_port": 18080,
    }))?;
    assert_eq!(revoked["remote_port"], 18080);
    assert!(
        revoked["aborted_streams"].as_u64().unwrap_or(0) >= 1,
        "{revoked}"
    );

    // Request #2 on the exact same open socket must fail closed.
    let res2 = http_get_keepalive(&mut client);
    assert!(
        res2.is_err(),
        "expected EOF/reset after revoke, got {res2:?}"
    );
    // Wait briefly to be sure backend receives zero post-revocation requests.
    std::thread::park_timeout(Duration::from_millis(50));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sigkill_wedged_control_fence_recovers_with_monotonic_seq() -> io::Result<()> {
    let b = Bridge::start_with_state("human", false, |dir| {
        fs::write(
            dir.join("control-fence.json"),
            json!({"controller": "human", "boot_id": "boot1", "pid": 99_999_999u32}).to_string(),
        )
    })?;

    let first = b.connect(1, "boot1", 0)?;
    let record1: Value = serde_json::from_slice(&fs::read(b.dir.join("control-fence.json"))?)?;
    assert_eq!(record1["controller"], "human");
    assert_eq!(record1["boot_id"], "boot1");
    assert_eq!(record1["fence"], 1);
    assert_eq!(fs::read_to_string(b.dir.join("fence.seq"))?.trim(), "1");
    drop(first);
    eventually(|| !b.dir.join("control-fence.json").exists());

    let state: Value = serde_json::from_slice(&fs::read(&b.state)?)?;
    assert_eq!(state[0]["controller"], "agent");

    let second = b.connect(1, "boot1", 0)?;
    let record2: Value = serde_json::from_slice(&fs::read(b.dir.join("control-fence.json"))?)?;
    assert_eq!(record2["fence"], 2);
    assert_eq!(fs::read_to_string(b.dir.join("fence.seq"))?.trim(), "2");
    drop(second);
    eventually(|| !b.dir.join("control-fence.json").exists());
    Ok(())
}

#[test]
fn missing_pid_control_fence_stays_fail_closed() -> io::Result<()> {
    let b = Bridge::start_with_state("agent", false, |dir| {
        fs::write(
            dir.join("control-fence.json"),
            json!({"controller": "human", "boot_id": "boot1"}).to_string(),
        )
    })?;

    // Status 3 == Busy
    b.connect(1, "boot1", 3)?;
    assert!(b.dir.join("control-fence.json").exists());
    assert!(!b.dir.join("fence.seq").exists());
    Ok(())
}

#[test]
fn revoke_viewers_cuts_off_silent_human_and_viewer_and_restores_agent() -> io::Result<()> {
    let b = Bridge::start(false)?;
    let viewer = b.connect(0, "boot1", 0)?;
    let human = b.connect(1, "boot1", 0)?;
    eventually(|| b.dir.join("control-fence.json").exists());

    let state: Value = serde_json::from_slice(&fs::read(&b.state)?)?;
    assert_eq!(state[0]["controller"], "human");

    let res = b.ctl_ok(&json!({"cmd": "revoke_viewers"}))?;
    assert!(res["aborted_streams"].as_u64().unwrap_or(0) >= 2, "{res}");

    b.wait_eof(viewer);
    b.wait_eof(human);
    eventually(|| !b.dir.join("control-fence.json").exists());
    let state: Value = serde_json::from_slice(&fs::read(&b.state)?)?;
    assert_eq!(state[0]["controller"], "agent");
    Ok(())
}

#[test]
fn route_list_and_revoke_all_abort_multiple_concurrent_keepalive_streams() -> io::Result<()> {
    let b = Bridge::start(true)?;
    let hits = Arc::new(AtomicUsize::new(0));
    let backend = TestHttpServer::start(Arc::clone(&hits))?;
    let local_port = backend.port();
    let r1 = b.ctl_ok(&json!({
        "cmd": "route_add",
        "remote_port": 18081,
        "local_port": local_port,
        "boot_id": "boot1",
        "owner": "owner-1",
    }))?["relay_port"]
        .as_u64()
        .expect("relay_port") as u16;
    let r2 = b.ctl_ok(&json!({
        "cmd": "route_add",
        "remote_port": 18082,
        "local_port": local_port,
        "boot_id": "boot1",
        "owner": "owner-2",
    }))?["relay_port"]
        .as_u64()
        .expect("relay_port") as u16;

    let mut c1 = TcpStream::connect(("127.0.0.1", r1))?;
    let mut c2 = TcpStream::connect(("127.0.0.1", r1))?;
    let mut c3 = TcpStream::connect(("127.0.0.1", r2))?;
    for c in [&mut c1, &mut c2, &mut c3] {
        c.set_read_timeout(Some(Duration::from_secs(2)))?;
        c.set_nodelay(true)?;
        let resp = http_get_keepalive(c)?;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    let listed = b.ctl_ok(&json!({"cmd": "route_list"}))?;
    let routes = listed["routes"].as_array().expect("routes array");
    assert_eq!(routes.len(), 2);
    let total_active: u64 = routes
        .iter()
        .map(|r| r["active_streams"].as_u64().expect("active_streams"))
        .sum();
    assert_eq!(total_active, 3);

    let revoked = b.ctl_ok(&json!({"cmd": "route_revoke_all"}))?;
    assert_eq!(revoked["aborted_streams"], 3);

    let listed_after = b.ctl_ok(&json!({"cmd": "route_list"}))?;
    assert_eq!(listed_after["routes"].as_array().expect("routes").len(), 0);

    for c in [&mut c1, &mut c2, &mut c3] {
        assert!(http_get_keepalive(c).is_err());
    }
    std::thread::park_timeout(Duration::from_millis(50));
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    Ok(())
}

fn ws_client_frame(mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x82, 0x80 | payload.len() as u8];
    out.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    out
}

fn ws_read_server_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    let len = match hdr[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            stream.read_exact(&mut b)?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            stream.read_exact(&mut b)?;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    let mut data = vec![0u8; len];
    stream.read_exact(&mut data)?;
    Ok(data)
}

#[test]
fn fragmented_slow_tcp_input_survives_idle_poll() -> io::Result<()> {
    let b = Bridge::start(false)?;
    let mut socket = b.connect(1, "boot1", 0)?;
    // Send first half of a Touch(0, 0x0064, 0x00c8) message, pause > 250ms read timeout, send rest.
    socket.write_all(&[0x10, 0x00, 0x00])?;
    socket.flush()?;
    std::thread::park_timeout(Duration::from_millis(350));
    socket.write_all(&[0x64, 0x00, 0xc8])?;
    socket.flush()?;

    eventually(|| fs::metadata(b.dir.join("input.bin")).is_ok_and(|m| m.len() >= 32));
    let injected = fs::read(b.dir.join("input.bin"))?;
    assert_eq!(&injected[..2], &[2, 0]);

    // Clean Release proves the session stayed open and returned control to agent.
    socket.write_all(&[0x13])?;
    socket.flush()?;
    eventually(|| !b.dir.join("control-fence.json").exists());
    Ok(())
}

#[test]
fn fragmented_slow_ws_input_survives_idle_poll() -> io::Result<()> {
    let b = Bridge::start(false)?;
    let mut socket = TcpStream::connect(fs::read_to_string(&b.ready)?)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_nodelay(true)?;
    socket.write_all(
        b"GET /sw-emu-stream HTTP/1.1\r\n\
          Host: 127.0.0.1\r\n\
          Upgrade: websocket\r\n\
          Connection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
    )?;
    socket.flush()?;

    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        socket.read_exact(&mut byte)?;
        headers.push(byte[0]);
    }
    let header_text = String::from_utf8_lossy(&headers);
    assert!(header_text.starts_with("HTTP/1.1 101 "), "{header_text}");

    // Send interactive request for boot1 in a masked binary WebSocket frame.
    let req_frame = ws_client_frame([0x01, 0x02, 0x03, 0x04], b"SWEM\x01\x01\x00\x05boot1");
    socket.write_all(&req_frame)?;
    socket.flush()?;
    let reply = ws_read_server_frame(&mut socket)?;
    assert_eq!(reply, [b'S', b'W', b'E', b'M', 1, 0, 1, 1, 4, 56, 7, 128]);
    let _state_frame = ws_read_server_frame(&mut socket)?;

    // Split a single masked WS Touch frame across a 350ms pause (> 250ms idle poll).
    let touch_frame = ws_client_frame(
        [0xaa, 0xbb, 0xcc, 0xdd],
        &[0x10, 0x00, 0x00, 0x64, 0x00, 0xc8],
    );
    socket.write_all(&touch_frame[..4])?;
    socket.flush()?;
    std::thread::park_timeout(Duration::from_millis(350));
    socket.write_all(&touch_frame[4..])?;
    socket.flush()?;

    eventually(|| fs::metadata(b.dir.join("input.bin")).is_ok_and(|m| m.len() >= 32));
    let injected = fs::read(b.dir.join("input.bin"))?;
    assert_eq!(&injected[..2], &[2, 0]);

    // Release over WS confirms connection stayed healthy.
    socket.write_all(&ws_client_frame([0x12, 0x34, 0x56, 0x78], &[0x13]))?;
    socket.flush()?;
    eventually(|| !b.dir.join("control-fence.json").exists());
    Ok(())
}

#[test]
fn revoke_mid_partial_input_disconnects_promptly() -> io::Result<()> {
    let b = Bridge::start(false)?;
    let mut socket = b.connect(1, "boot1", 0)?;
    eventually(|| b.dir.join("control-fence.json").exists());

    // Send only the first 2 bytes of a 6-byte Touch message.
    socket.write_all(&[0x10, 0x00])?;
    socket.flush()?;

    let res = b.ctl_ok(&json!({"cmd": "revoke_viewers"}))?;
    assert!(res["aborted_streams"].as_u64().unwrap_or(0) >= 1, "{res}");

    b.wait_eof(socket);
    eventually(|| !b.dir.join("control-fence.json").exists());
    let state: Value = serde_json::from_slice(&fs::read(&b.state)?)?;
    assert_eq!(state[0]["controller"], "agent");
    Ok(())
}

#[test]
fn duplicate_control_socket_refuses_without_unlinking_live_bridge() -> io::Result<()> {
    let b = Bridge::start(true)?;
    let dup_ready = b._home.path().join("dup-ready");
    let output = Command::new(env!("CARGO_BIN_EXE_sw-emu-bridge"))
        .env_clear()
        .env("HOME", b._home.path())
        .env("PATH", b._home.path())
        .args(["--synthetic", "--listen", "127.0.0.1:0", "--state-file"])
        .arg(&b.state)
        .arg("--ready-file")
        .arg(&dup_ready)
        .arg("--control-socket")
        .arg(&b.ctrl)
        .output()?;
    assert!(!output.status.success(), "duplicate bridge should fail");
    assert!(b.ctrl.exists(), "live control socket must remain intact");
    assert!(!dup_ready.exists());
    b.ctl_ok(&json!({"cmd": "route_list"}))?;
    Ok(())
}
