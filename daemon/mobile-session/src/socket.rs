//! Private `0700` directory and `(dev, ino)`-checked `0600` Unix socket binding helpers.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// Inode identity used to guarantee cleanup only unlinks the socket file bound by this session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SocketIdentity {
    pub(super) dev: u64,
    pub(super) ino: u64,
}

pub(super) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if !dir.is_absolute() {
        return Err(format!(
            "session directory must be absolute: {}",
            dir.display()
        ));
    }
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-directory session dir: {}",
                    dir.display()
                ));
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("failed securing session dir {}: {e}", dir.display()))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("failed creating session dir {}: {e}", dir.display()))?;
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("failed stating session dir {}: {e}", dir.display()))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "created session directory is unsafe: {}",
                    dir.display()
                ));
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("failed securing session dir {}: {e}", dir.display()))?;
        }
        Err(err) => {
            return Err(format!(
                "failed inspecting session dir {}: {err}",
                dir.display()
            ));
        }
    }
    Ok(())
}

pub(super) fn bind_session_socket(
    socket_dir: &Path,
    socket_path: &Path,
) -> Result<(tokio::net::UnixListener, u32, SocketIdentity), String> {
    let dir_meta = std::fs::symlink_metadata(socket_dir)
        .map_err(|e| format!("failed inspecting socket dir {}: {e}", socket_dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(format!(
            "refusing unsafe socket directory: {}",
            socket_dir.display()
        ));
    }
    match std::fs::symlink_metadata(socket_path) {
        Ok(_) => {
            return Err(format!(
                "refusing to overwrite existing socket path: {}",
                socket_path.display()
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed inspecting socket path {}: {err}",
                socket_path.display()
            ));
        }
    }
    let std_listener = std::os::unix::net::UnixListener::bind(socket_path)
        .map_err(|e| format!("failed binding socket {}: {e}", socket_path.display()))?;
    // If stating fails we do not know `(dev, ino)` ownership, so leave the path alone.
    let sock_meta = std::fs::symlink_metadata(socket_path).map_err(|err| {
        format!(
            "failed stating bound socket {}: {err}",
            socket_path.display()
        )
    })?;
    let identity = SocketIdentity {
        dev: sock_meta.dev(),
        ino: sock_meta.ino(),
    };
    let owner_uid = sock_meta.uid();
    let cleanup = || remove_owned_socket(socket_path, identity);
    if let Err(err) = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
    {
        cleanup();
        return Err(format!(
            "failed setting 0600 permissions on {}: {err}",
            socket_path.display()
        ));
    }
    if dir_meta.uid() != owner_uid || (dir_meta.mode() & 0o077) != 0 {
        cleanup();
        return Err(format!(
            "socket directory {} is not private to uid {owner_uid}",
            socket_dir.display()
        ));
    }
    std_listener.set_nonblocking(true).map_err(|err| {
        cleanup();
        format!(
            "failed setting nonblocking on {}: {err}",
            socket_path.display()
        )
    })?;
    let listener = tokio::net::UnixListener::from_std(std_listener).map_err(|err| {
        cleanup();
        format!("failed registering socket {}: {err}", socket_path.display())
    })?;
    Ok((listener, owner_uid, identity))
}

/// Removes `path` only if its current `(dev, ino)` still matches the socket bound by this session.
pub(super) fn remove_owned_socket(path: &Path, expected: SocketIdentity) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.dev() == expected.dev && meta.ino() == expected.ino {
        let _ = std::fs::remove_file(path);
    }
}
