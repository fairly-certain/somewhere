//! scrcpy-server 3.3.1. A separate control-only instance uses raw display
//! coordinates, so the shared video instance must run at native resolution.
use crate::process::command;
use crate::protocol::{Display, Frame, Input, MAX_FRAME, invalid, read};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(8);

fn adb(serial: &str, bounded: bool) -> Command {
    let mut cmd = if bounded {
        let mut timeout = command("timeout");
        timeout.args(["-k", "1", "8", "adb"]);
        timeout
    } else {
        command("adb")
    };
    cmd.args(["-s", serial]).stdin(Stdio::null());
    cmd
}

fn run(serial: &str, args: &[&str]) -> io::Result<String> {
    let output = adb(serial, true).args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other("guest adb failed"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().into())
}

pub(crate) fn check_boot(serial: &str, expected: &str) -> io::Result<()> {
    let mut id = run(serial, &["shell", "getprop", "sys.boot_id"])?;
    if id.is_empty() {
        id = run(serial, &["shell", "cat", "/proc/sys/kernel/random/boot_id"])?;
    }
    if expected.is_empty() || id != expected {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) struct Server {
    child: Child,
    pub socket: TcpStream,
}

struct Forward<'a>(&'a str, String);
impl Drop for Forward<'_> {
    fn drop(&mut self) {
        if let Err(e) = run(self.0, &["forward", "--remove", &self.1]) {
            eprintln!("could not remove scrcpy forward: {e}");
        }
    }
}

impl Server {
    pub(crate) fn start(serial: &str, control: bool, boot: &str) -> io::Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        let id = (std::process::id() << 12 ^ NEXT.fetch_add(1, Ordering::Relaxed)) & 0x7fff_ffff;
        let jar = format!("/data/local/tmp/sw-scrcpy-{id:08x}.jar");
        run(
            serial,
            &["push", "/usr/local/share/scrcpy/scrcpy-server", &jar],
        )?;
        let port = run(
            serial,
            &[
                "forward",
                "tcp:0",
                &format!("localabstract:scrcpy_{id:08x}"),
            ],
        )?
        .parse::<u16>()
        .map_err(|_| invalid())?;
        // Remove the listener as soon as the one private socket is connected.
        let _forward = Forward(serial, format!("tcp:{port}"));
        let mut child = adb(serial, false)
            .args([
                "shell",
                &format!("CLASSPATH={jar}"),
                "app_process",
                "/",
                "com.genymobile.scrcpy.Server",
                "3.3.1",
                &format!("scid={id:08x}"),
                "tunnel_forward=true",
                "audio=false",
                "send_device_meta=false",
                "clipboard_autosync=false",
                "power_on=false",
                "downsize_on_error=false",
                &format!("control={control}"),
                &format!("video={}", !control),
            ])
            .stdout(Stdio::null())
            .spawn()?;
        match connect(port, &mut child) {
            Ok(socket) => {
                let server = Self { socket, child };
                check_boot(serial, boot)?;
                Ok(server)
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(e)
            }
        }
    }
}

fn connect(port: u16, child: &mut Child) -> io::Result<TcpStream> {
    for _ in 0..200 {
        if child.try_wait()?.is_some() {
            break;
        }
        let mut socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        // ADB accepts before the Android localabstract socket is ready.
        match read(&mut socket) {
            Ok([0]) => return Ok(socket),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
                ) => {}
            _ => return Err(invalid()),
        }
        std::thread::park_timeout(Duration::from_millis(40));
    }
    Err(io::Error::other("scrcpy-server did not start"))
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(crate) fn header(r: &mut impl Read) -> io::Result<Display> {
    let codec = match &read::<4>(r)? {
        b"h264" => 1,
        b"h265" => 2,
        _ => return Err(invalid()),
    };
    let mut dimension = || {
        let size = u32::from_be_bytes(read(r)?);
        if size == 0 {
            return Err(invalid());
        }
        u16::try_from(size).map_err(|_| invalid())
    };
    Ok(Display {
        codec,
        width: dimension()?,
        height: dimension()?,
    })
}

pub(crate) fn packet(r: &mut impl Read) -> io::Result<Frame> {
    let flags = u64::from_be_bytes(read(r)?);
    let len = u32::from_be_bytes(read(r)?) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(invalid());
    }
    let mut data = vec![0; len];
    r.read_exact(&mut data)?;
    let kind = match flags >> 62 {
        2 | 3 => 1,
        1 => 2,
        _ => 3,
    };
    Ok(Frame {
        kind,
        pts: flags & ((1 << 62) - 1),
        data: data.into(),
    })
}

pub(crate) fn inject(w: &mut dyn Write, input: Input, display: Display) -> io::Result<()> {
    let mut msg = Vec::new();
    match input {
        Input::Touch(action, x, y) => {
            let action = [0, 2, 1][action as usize]; // Android DOWN, MOVE, UP
            let coord = |value: u16, size: u16| {
                (u32::from(value) * u32::from(size - 1) / 65535).to_be_bytes()
            };
            msg.extend([2, action]);
            msg.extend((-2i64).to_be_bytes()); // generic finger
            msg.extend(coord(x, display.width));
            msg.extend(coord(y, display.height));
            msg.extend(display.width.to_be_bytes());
            msg.extend(display.height.to_be_bytes());
            msg.extend(if action == 1 { [0; 2] } else { [255; 2] });
            msg.extend([0; 8]); // action button and buttons
        }
        Input::Key(action, key) => {
            msg.extend([0, action]);
            msg.extend(key.to_be_bytes());
            msg.extend([0; 8]); // repeat and meta state
        }
        Input::Text(text) => {
            let mut rest = text.as_str();
            while !rest.is_empty() {
                let (chunk, tail) = rest.split_at(rest.floor_char_boundary(300));
                msg.push(1);
                msg.extend((chunk.len() as u32).to_be_bytes());
                msg.extend(chunk.as_bytes());
                rest = tail;
            }
        }
        Input::Release => return Err(invalid()),
    }
    w.write_all(&msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v3_header_and_packets() -> io::Result<()> {
        let display = header(&mut &b"h265\0\0\x04\x38\0\0\x09\x60"[..])?;
        assert_eq!(
            (display.codec, display.width, display.height),
            (2, 1080, 2400)
        );
        for (flag, kind) in [(0x80, 1), (0x40, 2), (0, 3)] {
            let frame = packet(&mut &[flag, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 5, 0, 0, 0, 1, 7][..])?;
            assert_eq!((frame.kind, frame.pts), (kind, 42));
            assert_eq!(&*frame.data, [0, 0, 0, 1, 7]);
        }
        assert!(packet(&mut &[0, 0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 1][..]).is_err());
        Ok(())
    }
}
