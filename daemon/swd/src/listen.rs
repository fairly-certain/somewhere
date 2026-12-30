//! `--foreground` and init socket activation: delegates to [`crate::activation::activated`]
//! (systemd `LISTEN_FDS == 1` on Linux, clearing the `LISTEN_*` variables, and
//! `launch_activate_socket` on macOS) and otherwise binds the socket itself. The socket's
//! directory is made private, a socket another server still answers on is refused, a stale
//! one is replaced, and the new one is the user's alone.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::SwdError;

/// The longest Unix socket path every supported system accepts: macOS allows 103 bytes,
/// Linux 107.
pub const MAX_SOCKET_PATH: usize = 103;

/// Adopts the init system's inherited listener via [`crate::activation::activated`] when
/// present (leaving `path` untouched), and otherwise binds `path` directly via [`bind`].
pub fn listen_or_bind(path: &Path) -> Result<std::os::unix::net::UnixListener, SwdError> {
    if let Some(listener) = crate::activation::activated()? {
        return Ok(listener);
    }
    bind(path)
}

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

    #[test]
    fn listen_or_bind_delegates_activation_and_rejects_multiple_fds() {
        assert!(
            !crate::activation::inherited(None, None, 42).unwrap(),
            "no activation env means bind"
        );
        assert!(
            !crate::activation::inherited(Some("41"), Some("1"), 42).unwrap(),
            "pid mismatch means bind"
        );
        assert!(crate::activation::inherited(Some("42"), Some("1"), 42).unwrap());
        assert!(
            matches!(
                crate::activation::inherited(Some("42"), Some("2"), 42),
                Err(SwdError::Activation(_))
            ),
            "LISTEN_FDS > 1 must be refused with SwdError::Activation"
        );
    }

    #[test]
    fn listen_or_bind_falls_back_cleanly_on_pid_mismatch() {
        let _forks = crate::FORKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir_in("/tmp")
            .or_else(|_| tempfile::tempdir())
            .unwrap();
        let path = dir.path().join("fallback.sock");
        // Verify the mismatch check directly without mutating process env in parallel tests.
        let mismatched = (std::process::id().wrapping_add(1)).to_string();
        assert!(
            !crate::activation::inherited(Some(&mismatched), Some("1"), std::process::id())
                .unwrap()
        );
        let listener = listen_or_bind(&path).unwrap();
        assert!(path.exists());
        drop(listener);
    }
}
