//! Local Docker Engine Unix socket discovery matching `providers/compute/docker/src/socket.rs`.

use std::path::{Path, PathBuf};

use serde::Serialize;

const DEFAULT_DOCKER_SOCKET: &str = "/var/run/docker.sock";

/// Detected local runtime description returned by `sw init`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DetectedRuntime {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    pub available: bool,
    pub detail: String,
}

/// Ordered Docker fallback sockets matching `providers/compute/docker/src/socket.rs` on Linux:
/// 1. `$XDG_RUNTIME_DIR/docker.sock`
/// 2. `$HOME/.docker/run/docker.sock`
/// 3. `$HOME/.orbstack/run/docker.sock`
/// 4. `$HOME/.colima/default/docker.sock`
/// 5. `/var/run/docker.sock`
/// 6. `$HOME/.rd/docker.sock`
pub fn docker_fallback_sockets_linux(
    xdg_runtime_dir: Option<&Path>,
    home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(xdg) = xdg_runtime_dir.filter(|p| !p.as_os_str().is_empty()) {
        push(xdg.join("docker.sock"));
    }
    if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
        push(h.join(".docker/run/docker.sock"));
        push(h.join(".orbstack/run/docker.sock"));
        push(h.join(".colima/default/docker.sock"));
    }
    push(PathBuf::from(DEFAULT_DOCKER_SOCKET));
    if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
        push(h.join(".rd/docker.sock"));
    }
    out
}

/// Ordered Docker fallback sockets matching `providers/compute/docker/src/socket.rs` on macOS:
/// 1. `$HOME/.docker/run/docker.sock`
/// 2. `$HOME/.orbstack/run/docker.sock`
/// 3. `$HOME/.colima/default/docker.sock`
/// 4. `/var/run/docker.sock`
/// 5. `$HOME/.rd/docker.sock`
pub fn docker_fallback_sockets_darwin(home: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
        push(h.join(".docker/run/docker.sock"));
        push(h.join(".orbstack/run/docker.sock"));
        push(h.join(".colima/default/docker.sock"));
    }
    push(PathBuf::from(DEFAULT_DOCKER_SOCKET));
    if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
        push(h.join(".rd/docker.sock"));
    }
    out
}

/// Parses a `DOCKER_HOST` value, returning `Some(path)` only for local absolute `unix:///...`.
pub fn parse_docker_host_unix(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("unix://")?;
    (rest.starts_with('/') && rest.len() > 1).then(|| PathBuf::from(rest))
}

/// Resolves Docker runtime with fail-closed `DOCKER_HOST` handling and injectable probe.
pub fn resolve_docker_runtime<F>(
    docker_host: Option<&str>,
    xdg_runtime_dir: Option<&Path>,
    home: Option<&Path>,
    is_darwin: bool,
    probe: F,
) -> DetectedRuntime
where
    F: Fn(&Path) -> bool,
{
    if let Some(raw) = docker_host.map(str::trim).filter(|s| !s.is_empty()) {
        let Some(sock) = parse_docker_host_unix(raw) else {
            return DetectedRuntime {
                kind: "docker".to_owned(),
                socket: None,
                available: false,
                detail: format!("DOCKER_HOST={raw:?} is not a supported local unix:/// socket"),
            };
        };
        let ok = probe(&sock);
        let disp = sock.display().to_string();
        return DetectedRuntime {
            kind: "docker".to_owned(),
            socket: Some(disp.clone()),
            available: ok,
            detail: if ok {
                format!("Docker socket {disp} (zero root)")
            } else {
                format!("DOCKER_HOST socket {disp} is unavailable or not connectable")
            },
        };
    }

    let candidates = if is_darwin {
        docker_fallback_sockets_darwin(home)
    } else {
        docker_fallback_sockets_linux(xdg_runtime_dir, home)
    };
    for sock in candidates {
        if probe(&sock) {
            let disp = sock.display().to_string();
            return DetectedRuntime {
                kind: "docker".to_owned(),
                socket: Some(disp.clone()),
                available: true,
                detail: format!("Docker socket {disp} (zero root)"),
            };
        }
    }
    DetectedRuntime {
        kind: "docker".to_owned(),
        socket: None,
        available: false,
        detail: "Docker socket not found; start rootless Docker, Docker Engine, or Rancher Desktop in Moby mode".to_owned(),
    }
}

/// Detects the preferred zero-privilege local runtime for the host OS.
pub(crate) fn detect_zero_priv_runtime(
    docker_host: Option<&str>,
    xdg_runtime_dir: Option<&Path>,
    home: Option<&Path>,
    pref: &str,
) -> DetectedRuntime {
    #[cfg(target_os = "macos")]
    {
        if pref != "docker"
            && let Some(p) = sw_client_cli_core::process::look_path("container")
        {
            return DetectedRuntime {
                kind: "apple".to_owned(),
                socket: Some(p.display().to_string()),
                available: true,
                detail: "Apple containerization (zero root)".to_owned(),
            };
        }
        let rt = resolve_docker_runtime(
            docker_host,
            xdg_runtime_dir,
            home,
            true,
            probe_docker_socket,
        );
        if rt.available || pref == "docker" || docker_host.is_some_and(|s| !s.trim().is_empty()) {
            return rt;
        }
        DetectedRuntime {
            kind: "apple".to_owned(),
            socket: None,
            available: false,
            detail: "install Apple containerization or Docker Desktop/Colima/OrbStack/Rancher Desktop in Moby mode (zero root)".to_owned(),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pref;
        resolve_docker_runtime(
            docker_host,
            xdg_runtime_dir,
            home,
            false,
            probe_docker_socket,
        )
    }
}

/// Checks whether `path` is a live connectable Unix domain socket.
pub fn probe_docker_socket(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        let Ok(lmeta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        let target_meta = if lmeta.file_type().is_symlink() {
            match std::fs::metadata(path) {
                Ok(m) => m,
                Err(_) => return false,
            }
        } else {
            lmeta
        };
        if !target_meta.file_type().is_socket() {
            return false;
        }
        std::os::unix::net::UnixStream::connect(path).is_ok()
    }
    #[cfg(not(unix))]
    {
        path.exists()
    }
}
