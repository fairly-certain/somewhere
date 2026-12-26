//! 0600 Unix control socket server and `sw-emu-bridge ctl` client.
use crate::server::Bridge;
use serde_json::{Value, json};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

const MAX_REQ_BYTES: usize = 8 * 1024;
const MAX_RESP_BYTES: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn usage_err() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: sw-emu-bridge ctl <SOCKET_PATH> <JSON_LINE>",
    )
}

pub(crate) struct ControlSocket {
    path: PathBuf,
    dev: u64,
    ino: u64,
    listener: Option<UnixListener>,
}

fn lock_control_path(path: &Path) -> io::Result<fs::File> {
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let file = match fs::File::create_new(&lock_path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => fs::File::open(&lock_path)?,
        Err(e) => return Err(e),
    };
    file.lock()?;
    Ok(file)
}

impl ControlSocket {
    pub(crate) fn bind(path: PathBuf) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let _bind_lock = lock_control_path(&path)?;
        match path.symlink_metadata() {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "control socket path exists and is not a socket",
                    ));
                }
                match UnixStream::connect(&path) {
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            "control socket already active",
                        ));
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                        ) =>
                    {
                        match fs::remove_file(&path) {
                            Ok(()) => {}
                            Err(rm_err) if rm_err.kind() == io::ErrorKind::NotFound => {}
                            Err(rm_err) => return Err(rm_err),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(&path)?;
        if let Err(e) = fs::set_permissions(&path, fs::Permissions::from_mode(0o600)) {
            drop(listener);
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) => {
                drop(listener);
                let _ = fs::remove_file(&path);
                return Err(e);
            }
        };
        Ok(Self {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
            listener: Some(listener),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn take_listener(&mut self) -> Option<UnixListener> {
        self.listener.take()
    }
}

impl Drop for ControlSocket {
    fn drop(&mut self) {
        let _ = self.listener.take();
        if let Ok(_bind_lock) = lock_control_path(&self.path)
            && let Ok(meta) = self.path.symlink_metadata()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn read_bounded_line(reader: impl BufRead, max: usize) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader.take((max + 1) as u64).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control line exceeds maximum length",
        ));
    }
    while buf.ends_with(b"\n") || buf.ends_with(b"\r") {
        buf.pop();
    }
    let line = String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utf-8"))?;
    Ok(Some(line))
}

fn parse_port(val: &Value, name: &str) -> Result<u16, String> {
    let port = val
        .get(name)
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("missing or invalid {name}"))?;
    Ok(port)
}

fn parse_non_empty_str<'a>(val: &'a Value, name: &str) -> Result<&'a str, String> {
    val.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing or invalid {name}"))
}

fn handle_command<'s>(line: &str, bridge: &Bridge<'s>, scope: &'s thread::Scope<'s, '_>) -> Value {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return json!({"ok": false, "error": format!("invalid json: {e}")}),
    };
    let Some(cmd) = req.get("cmd").and_then(Value::as_str) else {
        return json!({"ok": false, "error": "missing cmd"});
    };
    match cmd {
        "revoke_viewers" => {
            let aborted = bridge.revoke_viewers();
            json!({"ok": true, "aborted_streams": aborted})
        }
        "route_add" => {
            let remote_port = match parse_port(&req, "remote_port") {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let local_port = match parse_port(&req, "local_port") {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let boot_id = match parse_non_empty_str(&req, "boot_id") {
                Ok(s) => s,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let owner = match parse_non_empty_str(&req, "owner") {
                Ok(s) => s,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            match bridge
                .relay
                .route_add(scope, remote_port, local_port, boot_id, owner)
            {
                Ok(relay_port) => json!({
                    "ok": true,
                    "remote_port": remote_port,
                    "local_port": local_port,
                    "relay_port": relay_port,
                }),
                Err(e) => json!({"ok": false, "error": e.to_string()}),
            }
        }
        "route_revoke" => {
            let remote_port = match parse_port(&req, "remote_port") {
                Ok(p) => p,
                Err(e) => return json!({"ok": false, "error": e}),
            };
            let aborted = bridge.relay.route_revoke(remote_port);
            json!({
                "ok": true,
                "remote_port": remote_port,
                "aborted_streams": aborted,
            })
        }
        "route_revoke_all" => {
            let aborted = bridge.relay.route_revoke_all();
            json!({"ok": true, "aborted_streams": aborted})
        }
        "route_list" => {
            let routes = bridge.relay.route_list();
            json!({"ok": true, "routes": routes})
        }
        other => json!({"ok": false, "error": format!("unknown cmd: {other}")}),
    }
}

pub(crate) fn serve<'s>(
    listener: UnixListener,
    bridge: Arc<Bridge<'s>>,
    scope: &'s thread::Scope<'s, '_>,
    shutdown: Arc<AtomicBool>,
) {
    for stream in listener.incoming() {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut stream) = stream else {
            break;
        };
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let resp = match read_bounded_line(BufReader::new(&stream), MAX_REQ_BYTES) {
            Ok(Some(line)) => handle_command(&line, &bridge, scope),
            Ok(None) => continue,
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        };
        let _ = writeln!(stream, "{resp}");
        let _ = stream.flush();
    }
}

pub(crate) fn wake(path: &Path) {
    let _ = UnixStream::connect(path);
}

pub(crate) fn client(socket_path: &Path, json_line: &str) -> io::Result<()> {
    if json_line.contains('\n') || json_line.contains('\r') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control request must be a single line",
        ));
    }
    if json_line.len() > MAX_REQ_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control request exceeds 8 KiB",
        ));
    }
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    writeln!(stream, "{json_line}")?;
    stream.flush()?;
    let line = read_bounded_line(BufReader::new(&stream), MAX_RESP_BYTES)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "empty control response"))?;
    writeln!(io::stdout(), "{line}")?;
    let parsed: Value = serde_json::from_str(&line).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("invalid response: {e}"))
    })?;
    if parsed.get("ok").and_then(Value::as_bool) == Some(true) {
        return Ok(());
    }
    let msg = parsed.get("error").and_then(Value::as_str).unwrap_or(&line);
    eprintln!("{msg}");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_refuses_live_socket_and_replaces_stale_socket() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ctrl.sock");

        let live = ControlSocket::bind(path.clone())?;
        let err = match ControlSocket::bind(path.clone()) {
            Ok(_) => panic!("expected live socket bind to fail"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(path.exists(), "live socket must not be unlinked");
        let _ = UnixStream::connect(&path)?;

        // Simulate a replaced socket inode: dropping the old handle must leave the replacement intact.
        let replacement_path = dir.path().join("ctrl-new.sock");
        let replacement = ControlSocket::bind(replacement_path.clone())?;
        fs::rename(&replacement_path, &path)?;
        drop(live);
        assert!(path.exists(), "drop must not unlink a different inode");
        drop(replacement);

        // Stale socket file with no listener must be replaced cleanly.
        fs::remove_file(&path)?;
        let stale = UnixListener::bind(&path)?;
        drop(stale);
        assert!(path.exists());
        let rebound = ControlSocket::bind(path.clone())?;
        assert!(path.exists());
        drop(rebound);
        assert!(!path.exists());
        Ok(())
    }
}
