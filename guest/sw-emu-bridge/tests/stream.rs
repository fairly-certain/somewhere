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
            let script = home.path().join("adb");
            fs::write(
                &script,
                r#"#!/bin/sh
[ "$1 $2" = "-s emulator-5554" ] || exit 1
shift 2
echo "$*" >>"$HOME/calls"
case "$*" in
    'shell getprop sys.boot_id') echo boot1 ;;
    'push /usr/local/share/scrcpy/scrcpy-server '*) ;;
    'forward tcp:0 localabstract:scrcpy_'*) echo "$PORT" ;;
    'forward --remove tcp:'*) ;;
    'shell CLASSPATH='*) exec sleep 15 ;;
    *) exit 2 ;;
esac
"#,
            )?;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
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

fn frame(s: &mut TcpStream, kind: u8) -> io::Result<Vec<u8>> {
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

fn state(s: &mut TcpStream, expected: &str) -> io::Result<()> {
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

#[test]
fn private_adb_starts_control_only_after_grant() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let b = Bridge::launch(false, Some(listener.local_addr()?.port()), false, false)?;
    let connect = |mode| {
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
    };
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
    assert!(!log.contains("5555"));
    human.write_all(&[0x11, 1, 0, 0, 0, 4])?;
    let mut key = [0; 14];
    control.read_exact(&mut key)?;
    assert_eq!(key[..6], [0, 1, 0, 0, 0, 4]);
    human.write_all(&[0x13])?;
    state(&mut observer, "agent")?;
    assert_eq!(control.read(&mut [0])?, 0);
    refused(human, 0x12)?;
    drop(observer);
    assert_eq!(video.read(&mut [0])?, 0);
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

#[test]
fn ios_tools_are_pinned_to_the_boot_and_stop_with_the_last_viewer() -> io::Result<()> {
    // Omit --serial to exercise state-file discovery.
    let b = Bridge::launch(false, None, true, false)?;
    let script = |name: &str, body: &str| -> io::Result<()> {
        let path = b.home.path().join(name);
        fs::write(&path, body)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    };
    script(
        "xcrun",
        r#"#!/bin/sh
case "$*" in
    "simctl list devices -j")
        state=Booted
        if [ -f "$HOME/off" ]; then state=Shutdown; fi
        echo "{\"devices\":{\"iOS\":[{\"udid\":\"01234567-89AB-CDEF-0123-456789ABCDEF\",\"state\":\"$state\"}]}}" ;;
    "simctl io 01234567-89AB-CDEF-0123-456789ABCDEF screenshot --type=jpeg --mask=ignored "*)
        [ "$7" != "-" ] || exit 4
        printf '\377\330\377\300\000\007\010\007\200\004\070\377\331' >"$7" ;;
    *) exit 2 ;;
esac
"#,
    )?;
    script(
        "ffmpeg",
        r#"#!/usr/bin/perl
open my $f, ">>", "$ENV{HOME}/ffmpeg.log" or die;
print $f "$$ @ARGV\n";
close $f;
$| = 1;
while (read STDIN, my $jpeg, 13) {
    print "\0\0\1\x09\0\0\1\x67\0\0\1\x68\0\0\1\x65\0\0\1\x09\0\0\1\x41";
}
"#,
    )?;
    let log = b.home.path().join("ffmpeg.log");
    b.connect(1, "boot1", 2)?;
    let off = b.home.path().join("off");
    fs::write(&off, "")?;
    b.connect(0, "boot1", 1)?;
    fs::remove_file(&off)?;
    let saved = b.dir.join("boot");
    fs::write(
        &saved,
        json!({"serial":UDID,"boot_id":"boot1","stamp":"previous"}).to_string(),
    )?;
    b.connect(0, "boot1", 1)?;
    fs::remove_file(saved)?;
    assert!(!log.exists());
    let mut observer = b.connect(0, "boot1", 0)?;
    assert_eq!(
        frame(&mut observer, 1)?,
        [0, 0, 0, 1, 0x67, 0, 0, 0, 1, 0x68]
    );
    assert_eq!(frame(&mut observer, 2)?, [0, 0, 0, 1, 0x65]);
    assert_eq!(frame(&mut observer, 3)?, [0, 0, 0, 1, 0x41]);
    script(
        "agent-device",
        r#"#!/bin/sh
[ -f "$HOME/.local/state/sw-ios/control-fence.json" ] || exit 3
echo "$*" >>"$HOME/actions"
"#,
    )?;
    let mut human = b.connect(1, "boot1", 0)?;
    state(&mut observer, "human")?;
    human.write_all(&[0x10, 0, 255, 255, 0, 0, 0x10, 2, 255, 255, 0, 0])?;
    for key in [3, 111, 66, 67] {
        human.write_all(&[0x11, 0, 0, 0, 0, key])?;
    }
    human.write_all(&[0x12, 0, 3, b'-', b'h', b'i', 0x13])?;
    state(&mut observer, "agent")?;
    b.controller("agent")?;
    let actions = fs::read_to_string(b.home.path().join("actions"))?;
    let expected = [
        "press 1079 0",
        "home",
        "keyboard dismiss",
        "keyboard enter",
        "type \u{8}",
        "type -- -hi",
    ];
    assert_eq!(
        actions,
        expected
            .map(|a| format!("--platform ios --udid {UDID} {a}\n"))
            .concat()
    );
    drop(human);
    let logged = fs::read_to_string(log)?;
    assert_eq!(logged.lines().count(), 1);
    assert!(logged.contains("libx264"));
    #[cfg(target_os = "linux")]
    let pid = logged.split_whitespace().next().unwrap();
    drop(observer);
    #[cfg(target_os = "linux")]
    eventually(|| !std::path::Path::new(&format!("/proc/{pid}")).exists());
    Ok(())
}
