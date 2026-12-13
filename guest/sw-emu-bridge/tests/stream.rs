#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::Duration;
use tempfile::TempDir;

const UDID: &str = "01234567-89AB-CDEF-0123-456789ABCDEF";

struct Bridge {
    child: Child,
    home: TempDir,
    dir: PathBuf,
    state: PathBuf,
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
    fn start(only: bool) -> io::Result<Self> {
        Self::launch(only, None, false, true)
    }

    fn launch(only: bool, adb: Option<u16>, ios: bool, synthetic: bool) -> io::Result<Self> {
        let home = tempfile::tempdir()?;
        let (platform, serial) = if ios {
            ("ios", UDID)
        } else {
            ("android", "emulator-5554")
        };
        let dir = home.path().join(format!(".local/state/sw-{platform}"));
        let state = home.path().join("emulators.json");
        fs::write(
            &state,
            json!([{"serial":serial,"platform":platform,
            "state":"ready","boot_id":"boot1","controller":"agent","app_package":"test.app"}])
            .to_string(),
        )?;
        let ready = home.path().join("ready");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sw-emu-bridge"));
        cmd.env_clear()
            .env("HOME", home.path())
            .env("PATH", home.path())
            .args(["--listen", "127.0.0.1:0", "--state-file"])
            .arg(&state)
            .arg("--ready-file")
            .arg(&ready);
        if ios {
            cmd.args(["--platform", "ios"]);
            if synthetic {
                cmd.args(["--serial", UDID]);
            }
        }
        if let Some(port) = adb {
            // Use one immutable executable across concurrent mock devices.
            let adb = fs::canonicalize("tests/stream/adb")?;
            assert_ne!(adb.metadata()?.permissions().mode() & 0o111, 0);
            std::os::unix::fs::symlink(adb, home.path().join("adb"))?;
            cmd.env("PORT", port.to_string())
                .env("PATH", format!("{}:/usr/bin:/bin", home.path().display()));
        } else if synthetic {
            cmd.arg("--synthetic");
        }
        if only {
            cmd.arg("--view-only-only");
        }
        let bridge = Self {
            child: cmd.spawn()?,
            dir,
            state,
            home,
        };
        eventually(|| ready.is_file());
        Ok(bridge)
    }

    fn connect(&self, mode: u8, boot: &str, status: u8) -> io::Result<TcpStream> {
        let mut socket = TcpStream::connect(fs::read_to_string(self.home.path().join("ready"))?)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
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

    fn controller(&self, expected: &str) -> io::Result<()> {
        let data: Value = serde_json::from_slice(&fs::read(&self.state)?)?;
        assert_eq!(data[0]["controller"], expected);
        assert_eq!(data[0]["app_package"], "test.app");
        let fence = self.dir.join("control-fence.json");
        assert_eq!(fence.exists(), expected == "human");
        if expected == "human" {
            let record: Value = serde_json::from_slice(&fs::read(fence)?)?;
            assert_eq!(record["boot_id"], "boot1");
        }
        Ok(())
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn frame(s: &mut impl Read, kind: u8) -> io::Result<Vec<u8>> {
    for _ in 0..50 {
        let mut h = [0; 13];
        s.read_exact(&mut h)?;
        let len = u32::from_be_bytes(h[9..].try_into().expect("frame length"));
        assert!(len <= 4_194_304);
        let mut payload = vec![0; len as usize];
        s.read_exact(&mut payload)?;
        if h[0] == kind {
            return Ok(payload);
        }
    }
    panic!("missing frame {kind}");
}

fn state(s: &mut impl Read, expected: &str) -> io::Result<()> {
    let msg: Value = serde_json::from_slice(&frame(s, 4)?)?;
    assert_eq!(
        msg,
        json!({"controller":expected,"width":1080,"height":1920})
    );
    Ok(())
}

fn refused(mut s: TcpStream, tag: u8) -> io::Result<()> {
    // No payload. Waiting for the rest would leave the connection open.
    s.write_all(&[tag])?;
    let mut buffer = [0; 1024];
    for _ in 0..32 {
        match s.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(()),
            Err(e) => return Err(e),
            _ => {}
        }
    }
    panic!("continued streaming after unauthorised input");
}

#[test]
fn observers_share_one_encoder_and_cannot_inject() -> io::Result<()> {
    let b = Bridge::start(false)?;
    let log = b.dir.join("encoder.log");
    assert!(fs::read(&log)?.is_empty());
    let mut first = b.connect(0, "boot1", 0)?;
    state(&mut first, "agent")?;
    for kind in 1..=3 {
        assert!(frame(&mut first, kind)?.starts_with(&[0, 0, 0, 1]));
    }
    for tag in [0x10, 0x11, 0x12] {
        let mut observer = b.connect(0, "boot1", 0)?;
        frame(&mut observer, 2)?;
        refused(observer, tag)?;
        b.controller("agent")?;
        assert!(fs::read(b.dir.join("input.bin"))?.is_empty());
    }
    frame(&mut first, 3)?;
    assert_eq!(fs::read_to_string(&log)?, "start\n");
    drop(first);
    eventually(|| fs::read_to_string(&log).is_ok_and(|s| s == "start\nstop\n"));
    Ok(())
}

#[test]
fn rejected_handshakes_start_nothing() -> io::Result<()> {
    let b = Bridge::start(true)?;
    b.connect(0, "old", 1)?;
    b.connect(1, "", 1)?;
    b.connect(1, "boot1", 2)?;
    b.controller("agent")?;
    assert!(fs::read(b.dir.join("encoder.log"))?.is_empty());
    Ok(())
}

#[test]
fn takeover_release_and_disconnect() -> io::Result<()> {
    let b = Bridge::start(false)?;
    let mut observer = b.connect(0, "boot1", 0)?;
    state(&mut observer, "agent")?;
    let mut human = b.connect(1, "boot1", 0)?;
    state(&mut observer, "human")?;
    b.controller("human")?;
    b.connect(1, "boot1", 3)?;
    refused(b.connect(0, "boot1", 0)?, 0x11)?;
    human.write_all(&[
        0x10, 1, 255, 255, 0, 0, 0x11, 0, 0, 0, 0, 66, 0x12, 0, 2, 0xc3, 0xa9, 0x13,
    ])?;
    state(&mut observer, "agent")?;
    b.controller("agent")?;
    let captured = b.dir.join("input.bin");
    let bytes = fs::read(&captured)?;
    assert_eq!(bytes.len(), 32 + 14 + 7);
    assert_eq!(bytes[..2], [2, 2]);
    assert_eq!(bytes[10..22], [0, 0, 4, 55, 0, 0, 0, 0, 4, 56, 7, 128]);
    assert_eq!(bytes[32..38], [0, 0, 0, 0, 0, 66]);
    assert_eq!(bytes[46..], [1, 0, 0, 0, 2, 0xc3, 0xa9]);
    frame(&mut human, 3)?;
    refused(human, 0x10)?;
    assert_eq!(fs::read(&captured)?, bytes);
    let next = b.connect(1, "boot1", 0)?;
    state(&mut observer, "human")?;
    drop(next);
    state(&mut observer, "agent")?;
    b.controller("agent")?;
    assert_eq!(fs::read_to_string(b.dir.join("encoder.log"))?, "start\n");
    Ok(())
}

#[test]
fn replacement_boot_rejects_stale_input_and_cleanup() -> io::Result<()> {
    let b = Bridge::start(false)?;
    let mut human = b.connect(1, "boot1", 0)?;
    state(&mut human, "human")?;
    let mut data: Value = serde_json::from_slice(&fs::read(&b.state)?)?;
    data[0]["boot_id"] = json!("boot2");
    data[0]["controller"] = json!("idle");
    fs::write(&b.state, data.to_string())?;
    human.write_all(&[0x11, 0, 0, 0, 0, 4])?;
    eventually(|| !b.dir.join("control-fence.json").exists());
    b.controller("idle")?;
    assert!(fs::read(b.dir.join("input.bin"))?.is_empty());
    Ok(())
}

#[path = "stream/android.rs"]
mod android;

fn android_bridge() -> io::Result<(Bridge, TcpListener)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let b = Bridge::launch(false, Some(listener.local_addr()?.port()), false, false)?;
    Ok((b, listener))
}

fn connect_adb(b: &Bridge, listener: &TcpListener, mode: u8) -> io::Result<(TcpStream, TcpStream)> {
    std::thread::scope(|scope| -> io::Result<_> {
        let client = scope.spawn(|| b.connect(mode, "boot1", 0));
        let mut backend = None;
        eventually(|| {
            backend = listener.accept().ok();
            backend.is_some()
        });
        let (mut socket, _) = backend.expect("private scrcpy socket");
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.write_all(&[0])?;
        if mode == 0 {
            socket.write_all(b"h264\0\0\x04\x38\0\0\x07\x80")?;
        }
        Ok((client.join().expect("handshake")?, socket))
    })
}

#[test]
fn private_adb_starts_control_only_after_grant() -> io::Result<()> {
    let (b, listener) = android_bridge()?;
    let connect = |mode| connect_adb(&b, &listener, mode);
    let calls = b.home.path().join("calls");
    assert!(!calls.exists());
    let (mut observer, mut video) = connect(0)?;
    state(&mut observer, "agent")?;
    video.write_all(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 0x67])?;
    assert_eq!(frame(&mut observer, 1)?, [0, 0, 0, 1, 0x67]);
    let log = fs::read_to_string(&calls)?;
    assert!(log.contains("control=false video=true"));
    assert!(!log.contains("control=true"));
    let (mut human, mut control) = connect(1)?;
    state(&mut observer, "human")?;
    let log = fs::read_to_string(&calls)?;
    assert_eq!(log.matches("control=true video=false").count(), 1);
    assert_eq!(log.matches("forward --remove").count(), 2);
    assert!(
        !log.split_whitespace()
            .any(|arg| arg == "5555" || arg.ends_with(":5555"))
    );
    let jars: Vec<_> = log
        .lines()
        .filter_map(|s| {
            s.strip_prefix("push /usr/local/share/scrcpy/scrcpy-server /data/local/tmp/")
        })
        .map(|name| b.home.path().join(name))
        .collect();
    assert_eq!(jars.len(), 2);
    assert_ne!(jars[0], jars[1]);
    assert!(jars.iter().all(|jar| jar.is_file()));
    human.write_all(&[0x11, 1, 0, 0, 0, 4])?;
    let mut key = [0; 14];
    control.read_exact(&mut key)?;
    assert_eq!(key[..6], [0, 1, 0, 0, 0, 4]);
    human.write_all(&[0x13])?;
    state(&mut observer, "agent")?;
    assert_eq!(control.read(&mut [0])?, 0);
    assert!(!jars[1].exists());
    assert!(jars[0].is_file());
    refused(human, 0x12)?;
    // The same encoder serves raw and WebSocket subscribers. Exercise both
    // extended WebSocket lengths at the exact framing boundaries.
    let mut ws = WebSocket::connect(&b, 0, "boot1", 0)?;
    for size in [125u32, 126, 65535, 65536] {
        let data = vec![0x42; size as usize];
        video.write_all(&(1u64 << 62).to_be_bytes())?;
        video.write_all(&size.to_be_bytes())?;
        video.write_all(&data)?;
        assert_eq!(frame(&mut ws, 2)?, data);
        assert_eq!(frame(&mut observer, 2)?, data);
    }
    drop(ws);
    drop(observer);
    assert_eq!(video.read(&mut [0])?, 0);
    eventually(|| !jars[0].exists());
    Ok(())
}

#[test]
fn ios_synthetic_takeover_and_observers() -> io::Result<()> {
    let only = Bridge::launch(true, None, true, true)?;
    only.connect(1, "boot1", 2)?;
    assert!(fs::read(only.dir.join("encoder.log"))?.is_empty());
    let b = Bridge::launch(false, None, true, true)?;
    let log = b.dir.join("encoder.log");
    b.connect(0, "old", 1)?;
    assert!(fs::read(&log)?.is_empty());
    let mut observer = b.connect(0, "boot1", 0)?;
    state(&mut observer, "agent")?;
    refused(b.connect(0, "boot1", 0)?, 0x12)?;
    let mut human = b.connect(1, "boot1", 0)?;
    state(&mut observer, "human")?;
    b.controller("human")?;
    b.connect(1, "boot1", 3)?;
    human.write_all(&[0x11, 0, 0, 0, 0, 3, 0x13])?;
    state(&mut observer, "agent")?;
    b.controller("agent")?;
    assert!(!fs::read(b.dir.join("input.bin"))?.is_empty());
    refused(human, 0x10)?;
    frame(&mut observer, 3)?;
    assert_eq!(fs::read_to_string(&log)?, "start\n");
    drop(observer);
    eventually(|| fs::read_to_string(&log).is_ok_and(|s| s == "start\nstop\n"));
    Ok(())
}

#[path = "stream/ios.rs"]
mod ios;

const UPGRADE: &str = concat!(
    "GET /sw-emu-stream HTTP/1.1\r\nHost: localhost\r\n",
    "Upgrade: WebSocket\r\nConnection: keep-alive, UpGrAdE\r\n",
    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ",
    // Official RFC 6455 section 4.2.2 example nonce ("the sample nonce").
    "dGhlIHNhbXBsZSB",
    "ub25jZQ==\r\n\r\n",
);

struct WebSocket {
    stream: TcpStream,
    remaining: usize,
}

impl WebSocket {
    fn http(b: &Bridge, request: &str, status: &str) -> io::Result<Self> {
        let mut stream = TcpStream::connect(fs::read_to_string(b.home.path().join("ready"))?)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_nodelay(true)?;
        stream.write_all(request.as_bytes())?;
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            response.push(byte[0]);
        }
        let response = String::from_utf8(response).expect("HTTP response headers");
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}\r\n")),
            "{response}"
        );
        if status.starts_with("101") {
            assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        }
        Ok(Self {
            stream,
            remaining: 0,
        })
    }

    fn send(&mut self, tag: u8, data: &[u8]) -> io::Result<()> {
        assert!(data.len() <= 125);
        let mask = [0x33, 0x66, 0x99, 0xcc];
        let mut bytes = vec![tag, 128 | data.len() as u8];
        bytes.extend(mask);
        bytes.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.stream.write_all(&bytes)
    }

    fn connect(b: &Bridge, mode: u8, boot: &str, status: u8) -> io::Result<Self> {
        let mut ws = Self::http(b, UPGRADE, "101 Switching Protocols")?;
        ws.send(0x02, b"SW")?;
        ws.send(0x89, b"hi")?;
        let mut pong = [0; 4];
        ws.stream.read_exact(&mut pong)?;
        assert_eq!(&pong, b"\x8a\x02hi");
        ws.send(0x8a, b"ok")?;
        let mut tail = vec![b'E', b'M', 1, mode, 0, boot.len() as u8];
        tail.extend(boot.as_bytes());
        ws.send(0x80, &tail)?;
        let mut reply = [0; 12];
        ws.read_exact(&mut reply)?;
        assert_eq!(&reply[..5], b"SWEM\x01");
        assert_eq!(reply[5], status);
        assert_eq!(reply[6], if status == 0 { mode } else { 0 });
        Ok(ws)
    }

    fn disconnected(&mut self) -> io::Result<()> {
        for _ in 0..64 {
            match self.stream.read(&mut [0; 1024]) {
                Ok(0) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(()),
                Err(e) => return Err(e),
                _ => {}
            }
        }
        panic!("continued streaming after refusal");
    }
}

impl Read for WebSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            let mut header = [0; 2];
            self.stream.read_exact(&mut header)?;
            assert_eq!(header[0], 0x82);
            assert_eq!(header[1] & 128, 0, "masked server frame");
            self.remaining = match header[1] {
                126 => {
                    let mut size = [0; 2];
                    self.stream.read_exact(&mut size)?;
                    let n = u16::from_be_bytes(size);
                    assert!(n >= 126);
                    usize::from(n)
                }
                127 => {
                    let mut size = [0; 8];
                    self.stream.read_exact(&mut size)?;
                    let n = u64::from_be_bytes(size);
                    assert!((65536..=4_194_304).contains(&n));
                    n as usize
                }
                n => usize::from(n),
            };
        }
        let n = self.remaining.min(buf.len());
        self.stream.read_exact(&mut buf[..n])?;
        self.remaining -= n;
        Ok(n)
    }
}

#[test]
fn websocket_viewers_receive_video_but_cannot_inject() -> io::Result<()> {
    let b = Bridge::start(true)?;
    WebSocket::connect(&b, 0, "old", 1)?;
    WebSocket::connect(&b, 1, "boot1", 2)?;
    assert!(fs::read(b.dir.join("encoder.log"))?.is_empty());
    let mut viewer = WebSocket::connect(&b, 0, "boot1", 0)?;
    state(&mut viewer, "agent")?;
    for kind in 1..=3 {
        assert!(frame(&mut viewer, kind)?.starts_with(&[0, 0, 0, 1]));
    }
    viewer.send(0x82, &[0x10])?;
    viewer.disconnected()?;
    b.controller("agent")?;
    assert!(fs::read(b.dir.join("input.bin"))?.is_empty());
    Ok(())
}

#[test]
fn websocket_takeover_shares_the_raw_control_fence() -> io::Result<()> {
    let b = Bridge::start(false)?;
    let mut viewer = WebSocket::connect(&b, 0, "boot1", 0)?;
    state(&mut viewer, "agent")?;
    let mut human = WebSocket::connect(&b, 1, "boot1", 0)?;
    state(&mut viewer, "human")?;
    b.controller("human")?;
    b.connect(1, "boot1", 3)?;
    WebSocket::connect(&b, 1, "boot1", 3)?;
    human.send(0x82, &[0x11, 0, 0, 0, 0, 66, 0x13])?;
    state(&mut viewer, "agent")?;
    b.controller("agent")?;
    let captured = fs::read(b.dir.join("input.bin"))?;
    assert_eq!(&captured[..6], &[0, 0, 0, 0, 0, 66]);
    human.send(0x82, &[0x10])?;
    human.disconnected()?;
    assert_eq!(fs::read(b.dir.join("input.bin"))?, captured);
    let mut next = WebSocket::connect(&b, 1, "boot1", 0)?;
    state(&mut viewer, "human")?;
    next.send(0x88, &[])?;
    state(&mut viewer, "agent")?;
    b.controller("agent")
}

#[test]
fn websocket_rejects_bad_upgrades_and_frames_before_join() -> io::Result<()> {
    let b = Bridge::start(false)?;
    WebSocket::http(&b, &UPGRADE.replace("/sw-emu-stream", "/"), "404 Not Found")?;
    for (query, status) in [
        ("?_generation=123", "101 Switching Protocols"),
        ("?other=1", "404 Not Found"),
        ("?_generation=1&other=1", "404 Not Found"),
    ] {
        let request = UPGRADE.replace(" HTTP/1.1", &format!("{query} HTTP/1.1"));
        WebSocket::http(&b, &request, status)?;
    }
    for bad in [
        UPGRADE.replace("HTTP/1.1", "HTTP/1.0"),
        UPGRADE.replace("WebSocket\r", "h2c\r"),
        UPGRADE.replace("UpGrAdE", "no-upgrade"),
        UPGRADE.replace("13\r", "12\r"),
        UPGRADE.replace("ZQ==", "ZR=="),
        UPGRADE.replace("Host:", &format!("X: {}\r\nHost:", "a".repeat(8192))),
    ] {
        WebSocket::http(&b, &bad, "400 Bad Request")?;
    }
    for bytes in [
        &[0x82, 0][..],                        // unmasked
        &[0x80, 128, 1, 2, 3, 4],              // orphan continuation
        &[0x81, 128, 1, 2, 3, 4],              // text
        &[0x09, 128],                          // fragmented ping
        &[0x82, 254, 0, 4],                    // non-minimal length
        &[0x82, 255, 0, 0, 0, 0, 0, 80, 0, 1], // 5 MiB + 1
    ] {
        let mut ws = WebSocket::http(&b, UPGRADE, "101 Switching Protocols")?;
        ws.stream.write_all(bytes)?;
        ws.disconnected()?;
    }
    b.controller("agent")?;
    assert!(fs::read(b.dir.join("encoder.log"))?.is_empty());
    Ok(())
}
