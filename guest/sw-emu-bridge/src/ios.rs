//! Headless CoreSimulator capture. One persistent encoder per shared video.
use crate::fence::{Fence, Guest};
use crate::process::{command, output};
use crate::protocol::{Display, Input, Request, invalid};
use serde_json::Value;
use std::env;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, ChildStdout, Stdio};
use std::sync::mpsc::Receiver;
use std::thread::{Scope, ScopedJoinHandle};
use std::time::Duration;

pub(crate) fn valid_udid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

pub(crate) fn check_boot(guest: &Guest, boot: &str) -> io::Result<()> {
    let bytes = output(command("xcrun").args(["simctl", "list", "devices", "-j"]))?;
    let list: Value = serde_json::from_slice(&bytes)?;
    let devices = list["devices"].as_object().ok_or_else(invalid)?;
    let device = devices
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .find(|d| d["udid"] == guest.serial && d["state"] == "Booted" && d["isAvailable"] != false)
        .ok_or_else(invalid)?;
    // The helper records CoreSimulator's timestamp when present. Detect
    // external reboots even before the next status refresh.
    let record = guest.dir.join("boot");
    if record.try_exists()? {
        let saved: Value = serde_json::from_slice(&std::fs::read(record)?)?;
        if saved["serial"] != guest.serial
            || saved["boot_id"] != boot
            || saved["stamp"] != device["lastBootedAt"].as_str().unwrap_or_default()
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(crate) fn has_input() -> bool {
    env::var_os("PATH").is_some_and(|path| {
        env::split_paths(&path).any(|dir| {
            dir.join("agent-device")
                .metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

pub(crate) fn inject(fence: &Fence, input: Input, display: Display) -> io::Result<()> {
    let serial = fence.check_ios_boot()?;
    let mut cmd = command("agent-device");
    cmd.args(["--platform", "ios", "--udid", serial]);
    match input {
        Input::Touch(0, x, y) => {
            let pixel =
                |v: u16, size: u16| (u32::from(v) * u32::from(size - 1) / 65535).to_string();
            cmd.args(["press", &pixel(x, display.width), &pixel(y, display.height)]);
        }
        Input::Key(0, 3) => {
            cmd.arg("home");
        }
        Input::Key(0, 4 | 111) => {
            cmd.args(["keyboard", "dismiss"]);
        }
        Input::Key(0, 66) => {
            cmd.args(["keyboard", "enter"]);
        }
        Input::Key(0, 67) => {
            cmd.args(["type", "\u{8}"]);
        }
        Input::Text(text) => {
            // Keep leading dashes in the payload, never in the tool's options.
            cmd.args(["type", "--", &text]);
        }
        // A press includes release. Ignore moves, key-up and unmapped keys.
        _ => return Ok(()),
    }
    output(&mut cmd)?;
    Ok(())
}

fn screenshot(dir: &std::path::Path, serial: &str) -> io::Result<Vec<u8>> {
    // CoreSimulator treats `-` as a literal filename rather than stdout.
    let file = tempfile::NamedTempFile::new_in(dir)?;
    let path = file.path().to_str().ok_or_else(invalid)?;
    output(command("xcrun").args([
        "simctl",
        "io",
        serial,
        "screenshot",
        "--type=jpeg",
        "--mask=ignored",
        path,
    ]))?;
    std::fs::read(file.path())
}

// Read the frame dimensions directly from the first JPEG start-of-frame
// marker, without starting an extra probe process or guessing a phone model.
fn display(data: &[u8], codec: u8) -> io::Result<Display> {
    let mut data = data.strip_prefix(&[0xff, 0xd8]).ok_or_else(invalid)?;
    while let [0xff, marker, hi, lo, rest @ ..] = data {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        if len < 2 {
            return Err(invalid());
        }
        let segment = rest.get(..len - 2).ok_or_else(invalid)?;
        if matches!(marker, 0xc0..=0xc3) {
            let [_, h1, h2, w1, w2, ..] = segment else {
                return Err(invalid());
            };
            let width = u16::from_be_bytes([*w1, *w2]);
            let height = u16::from_be_bytes([*h1, *h2]);
            if width == 0 || height == 0 {
                return Err(invalid());
            }
            return Ok(Display {
                codec,
                width,
                height,
            });
        }
        data = &rest[len - 2..];
    }
    Err(invalid())
}

pub(crate) struct Encoder<'s> {
    child: Child,
    writer: Option<ScopedJoinHandle<'s, ()>>,
}

impl<'s> Encoder<'s> {
    pub(crate) fn start(
        scope: &'s Scope<'s, '_>,
        guest: &Guest,
        boot: &str,
        stop: Receiver<()>,
    ) -> io::Result<(Self, Display, ChildStdout)> {
        let mut frame = screenshot(&guest.dir, &guest.serial)?;
        let screen = display(&frame, guest.codec)?;
        let mut cmd = command("ffmpeg");
        cmd.args([
            "-loglevel",
            "error",
            "-f",
            "image2pipe",
            "-vcodec",
            "mjpeg",
            "-framerate",
            "30",
            "-probesize",
            "32",
            "-analyzeduration",
            "0",
            "-i",
            "pipe:0",
        ]);
        let (format, filter) = if guest.codec == 2 {
            cmd.args(["-c:v", "hevc_videotoolbox", "-realtime", "1", "-bf", "0"]);
            ("hevc", "hevc_metadata=aud=insert")
        } else {
            cmd.args([
                "-c:v",
                "libx264",
                "-preset",
                "ultrafast",
                "-tune",
                "zerolatency",
            ]);
            ("h264", "h264_metadata=aud=insert")
        };
        let mut child = cmd
            .args([
                "-pix_fmt", "yuv420p", "-g", "30", "-bsf:v", filter, "-f", format, "pipe:1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut pipe = child.stdin.take().expect("piped");
        let out = child.stdout.take().expect("piped");
        let guest = guest.clone();
        let req = Request {
            interactive: false,
            boot: boot.into(),
        };
        let writer = scope.spawn(move || {
            while guest.check(&req).is_ok() && pipe.write_all(&frame).is_ok() {
                if stop.recv_timeout(Duration::from_millis(33)).is_ok() {
                    break;
                }
                let Ok(next) = screenshot(&guest.dir, &guest.serial) else {
                    break;
                };
                if !display(&next, screen.codec)
                    .is_ok_and(|d| d.width == screen.width && d.height == screen.height)
                {
                    break;
                }
                frame = next;
            }
        });
        Ok((
            Self {
                child,
                writer: Some(writer),
            },
            screen,
            out,
        ))
    }
}

impl Drop for Encoder<'_> {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}
