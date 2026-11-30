//! `--foreground`: `forged` binds the socket itself, where no init system passes one. The
//! socket's directory is made private, a socket another server still answers on is
//! refused, a stale one is replaced, and the new one is the user's alone.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::SwdError;

/// The longest Unix socket path every supported system accepts: macOS allows 103 bytes,
/// Linux 107.
pub const MAX_SOCKET_PATH: usize = 103;

/// Binds the socket at `path`.
pub fn bind(path: &Path) -> Result<std::os::unix::net::UnixListener, SwdError> {
    let length = path.as_os_str().len();
    if length > MAX_SOCKET_PATH {
        return Err(SwdError::Socket(format!(
            "the socket path is {length} bytes; Unix sockets allow at most {MAX_SOCKET_PATH}: {}",
            path.display()
        )));
    }
    let socket = |e: std::io::Error| SwdError::Socket(format!("{}: {e}", path.display()));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(socket)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(socket)?;
    }
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        return Err(SwdError::Socket(format!(
            "a Forge daemon is already serving {}",
            path.display()
        )));
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(socket(e)),
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(socket)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(socket)?;
    listener.set_nonblocking(true).map_err(socket)?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_another_daemon_answers_on_is_refused_and_a_stale_one_replaced() {
        let _forks = crate::FORKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Use /tmp directly so a long TMPDIR (for example in an agent harness) never pushes
        // the Unix socket path past MAX_SOCKET_PATH (103 bytes).
        let dir = tempfile::tempdir_in("/tmp")
            .or_else(|_| tempfile::tempdir())
            .unwrap();
        let path = dir.path().join("state/sw-api.sock");
        let first = bind(&path).unwrap();
        assert!(bind(&path).is_err(), "a live socket is refused");
        drop(first);
        let again = bind(&path);
        assert!(again.is_ok(), "a stale socket is replaced: {again:?}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let long = dir.path().join("x".repeat(120));
        assert!(bind(&long).is_err());
    }
}
