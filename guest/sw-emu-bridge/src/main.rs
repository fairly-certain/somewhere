//! Guest-local sw-emu-stream v1 endpoint. Only expose through an authorised
//! machine forward. The wire protocol itself does not authenticate viewers.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
mod annexb;
mod control;
mod fence;
mod ios;
mod process;
mod protocol;
mod relay;
mod scrcpy;
mod server;
mod video;
mod ws;

use std::env;
use std::fs;
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

fn main() -> io::Result<()> {
    let mut raw_args = env::args().skip(1);
    let first = raw_args.next();
    if first.as_deref() == Some("ctl") {
        let sock = raw_args.next().ok_or_else(control::usage_err)?;
        let line = raw_args.next().ok_or_else(control::usage_err)?;
        if raw_args.next().is_some() {
            return Err(control::usage_err());
        }
        return control::client(Path::new(&sock), &line);
    }

    let mut platform = "android";
    let mut dir = None;
    let mut serial = None;
    let mut codec = 1;
    let mut state = PathBuf::from("/run/somewhere/emulators.json");
    let mut address = "127.0.0.1:27183".to_owned();
    let mut ready = None;
    let mut control_socket = None;
    let mut synthetic = false;
    let mut view_only = false;
    let mut args = first.into_iter().chain(raw_args);
    while let Some(flag) = args.next() {
        let mut value = || args.next().ok_or_else(protocol::invalid);
        match flag.as_str() {
            "--version" => {
                eprintln!(
                    "sw-emu-bridge {} (sw-emu-stream v1)",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(());
            }
            "--platform" => {
                platform = match value()?.as_str() {
                    "android" => "android",
                    "ios" => "ios",
                    _ => return Err(protocol::invalid()),
                }
            }
            "--serial" => serial = Some(value()?),
            "--dir" => dir = Some(PathBuf::from(value()?)),
            "--codec" => {
                codec = match value()?.as_str() {
                    "h264" => 1,
                    "h265" => 2,
                    _ => return Err(protocol::invalid()),
                }
            }
            "--listen" => address = value()?,
            "--state-file" => state = value()?.into(),
            "--ready-file" => ready = Some(PathBuf::from(value()?)),
            "--control-socket" => control_socket = Some(PathBuf::from(value()?)),
            "--synthetic" => synthetic = true,
            "--view-only-only" => view_only = true,
            _ => {
                return Err(io::Error::other(
                    "usage: sw-emu-bridge [--platform android|ios] [--serial ID] [--dir PATH] [--codec h264|h265] [--listen ADDRESS] [--state-file PATH] [--ready-file PATH] [--control-socket PATH] [--view-only-only] [--synthetic] | sw-emu-bridge ctl <SOCKET_PATH> <JSON_LINE>",
                ));
            }
        }
    }
    let dir = match dir {
        Some(dir) => dir,
        None => PathBuf::from(env::var_os("HOME").ok_or_else(protocol::invalid)?)
            .join(format!(".local/state/sw-{platform}")),
    };
    let serial = match serial {
        Some(id) => id,
        None if platform == "android" => "emulator-5554".into(),
        None => {
            let rows: serde_json::Value = serde_json::from_slice(&fs::read(&state)?)?;
            rows[0]["serial"]
                .as_str()
                .ok_or_else(protocol::invalid)?
                .to_owned()
        }
    };
    if serial.is_empty()
        || serial.starts_with('-')
        || serial.len() > 128
        || !serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        || (platform == "ios" && !ios::valid_udid(&serial))
    {
        return Err(protocol::invalid());
    }
    fs::create_dir_all(&dir)?;
    let synthetic = if synthetic {
        Some(server::Synthetic {
            log: tempfile::NamedTempFile::new_in(&dir)?.persist(dir.join("encoder.log"))?,
            input: tempfile::NamedTempFile::new_in(&dir)?.persist(dir.join("input.bin"))?,
        })
    } else {
        None
    };
    let listener = TcpListener::bind(address)?;
    let control_socket_path = control_socket.unwrap_or_else(|| dir.join("bridge.ctrl.sock"));
    let control_socket = control::ControlSocket::bind(control_socket_path)?;
    if let Some(file) = ready {
        fence::publish(&file, listener.local_addr()?.to_string().as_bytes())?;
    }
    server::serve(
        listener,
        control_socket,
        fence::Guest {
            state,
            dir,
            platform,
            serial,
            codec,
        },
        synthetic,
        view_only,
    )
}
