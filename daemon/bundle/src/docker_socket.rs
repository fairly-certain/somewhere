//! Host-side Docker Engine Unix socket discovery for confined provider bundles.
//!
//! When a provider bundle declares the Docker engine default socket (`/var/run/docker.sock`) and
//! the instance configuration omits `socket`, the bundle runs inside a sandbox (`bwrap` or
//! `sandbox-exec`) where host sockets and `DOCKER_HOST`/`XDG_RUNTIME_DIR` are intentionally
//! masked. The bundle sends `deps.http` requests naming its manifest default socket, and the
//! unconfined daemon resolves the real host socket here in the same deterministic priority order
//! as `sw-provider-docker`:
//!
//! 1. Explicit `DOCKER_HOST` (fail-closed: `unix:///...` verbatim, any other scheme refused)
//! 2. `$XDG_RUNTIME_DIR/docker.sock` (rootless Docker on Linux)
//! 3. `$HOME/.docker/run/docker.sock` (Docker Desktop)
//! 4. `$HOME/.orbstack/run/docker.sock` (OrbStack)
//! 5. `$HOME/.colima/default/docker.sock` (Colima)
//! 6. `/var/run/docker.sock` (system daemon default)
//! 7. `$HOME/.rd/docker.sock` (Rancher Desktop)

use std::path::{Path, PathBuf};

use sw_compute::InstanceId;

use crate::role::AllowedSocket;

/// The daemon's own paths no `deps.http` request reaches, whatever a configuration says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Forbidden {
    /// The daemon's API socket.
    pub socket: Option<PathBuf>,
    /// The daemon's state directory, and everything under it.
    pub state: Option<PathBuf>,
}

impl Forbidden {
    pub(crate) fn refuses(&self, socket: &Path) -> bool {
        self.socket.as_deref() == Some(socket)
            || self.state.as_deref().is_some_and(|s| socket.starts_with(s))
    }
}

/// Why a bundle's requested Unix socket could not be connected on the host.
#[derive(Debug)]
pub(crate) enum SocketResolutionError {
    /// Policy/allowlist refusal (forbidden daemon path or socket not allowed for this instance).
    Refused(String),
    /// Host-side Docker socket auto-discovery failed (for example, unsupported `DOCKER_HOST`
    /// scheme or unusable `/var/run/docker.sock`).
    Unavailable { program: String, message: String },
}

/// Returns `true` when `requested` is the process's own broker socket (and not the daemon's own
/// API socket), mirroring `role_http`'s confinement rule so confined compute providers can reach
/// their broker via `deps.http` even under `forbidden.state`.
pub(crate) fn is_own_broker_socket(
    broker_socket: Option<&Path>,
    requested: &Path,
    forbidden: &Forbidden,
) -> bool {
    broker_socket.is_some_and(|s| s == requested) && forbidden.socket.as_deref() != Some(requested)
}

/// Checks `requested` against `forbidden` and `allowed`, returning the host socket path to
/// connect to. When the instance omitted an explicit `socket` for a Docker default socket rule,
/// resolves the live host Docker socket in the unconfined daemon (still enforcing `forbidden`).
pub(crate) fn resolve_allowed_socket(
    instance: &InstanceId,
    allowed_sockets: &[AllowedSocket],
    requested: &Path,
    forbidden: &Forbidden,
) -> Result<PathBuf, SocketResolutionError> {
    resolve_allowed_socket_with(
        instance,
        allowed_sockets,
        requested,
        forbidden,
        resolve_docker_socket,
    )
}

fn resolve_allowed_socket_with<F>(
    instance: &InstanceId,
    allowed_sockets: &[AllowedSocket],
    requested: &Path,
    forbidden: &Forbidden,
    resolve_docker: F,
) -> Result<PathBuf, SocketResolutionError>
where
    F: FnOnce() -> Result<PathBuf, String>,
{
    if forbidden.refuses(requested) {
        return Err(SocketResolutionError::Refused(format!(
            "{} is the daemon's own; no bundle reaches it",
            requested.display()
        )));
    }
    let Some(allowed) = allowed_sockets.iter().find(|s| s.path == requested) else {
        return Err(SocketResolutionError::Refused(format!(
            "{} is not a socket the {instance} instance's configuration names",
            requested.display()
        )));
    };
    if !allowed.auto_docker {
        return Ok(requested.to_path_buf());
    }
    let resolved = resolve_docker().map_err(|message| SocketResolutionError::Unavailable {
        program: requested.display().to_string(),
        message,
    })?;
    if forbidden.refuses(&resolved) {
        return Err(SocketResolutionError::Refused(format!(
            "{} is the daemon's own; no bundle reaches it",
            resolved.display()
        )));
    }
    Ok(resolved)
}

/// The default Unix socket path declared in the Docker provider bundle manifest.
pub const DEFAULT_DOCKER_SOCKET: &str = "/var/run/docker.sock";

/// Environment inputs consulted during host-side Docker socket discovery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DockerSocketEnv {
    pub docker_host: Option<String>,
    pub xdg_runtime_dir: Option<PathBuf>,
    pub home: Option<PathBuf>,
}

impl DockerSocketEnv {
    /// Reads `DOCKER_HOST`, `XDG_RUNTIME_DIR`, and `HOME` from the host daemon's environment.
    pub fn from_process() -> Self {
        Self {
            docker_host: std::env::var("DOCKER_HOST").ok(),
            xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            home: std::env::var_os("HOME").map(PathBuf::from),
        }
    }
}

/// Extracts a local absolute Unix socket path from `DOCKER_HOST` (e.g.
/// `unix:///run/user/1000/docker.sock`). Rejects non-Unix schemes (`tcp://`, `ssh://`), empty
/// paths, and relative paths.
pub fn parse_docker_host_unix(value: &str) -> Option<PathBuf> {
    let trimmed = value.trim();
    let rest = trimmed.strip_prefix("unix://")?;
    if rest.starts_with('/') && rest.len() > 1 {
        Some(PathBuf::from(rest))
    } else {
        None
    }
}

/// Ordered, deduplicated host Unix socket candidates for Docker discovery under `env`.
///
/// When `DOCKER_HOST` is explicitly set (non-empty), no other candidates are included so host
/// discovery fails closed rather than silently falling through to `/var/run/docker.sock`.
pub fn docker_socket_candidates(env: &DockerSocketEnv) -> Vec<PathBuf> {
    if let Some(raw) = env
        .docker_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_docker_host_unix(raw).into_iter().collect();
    }

    let mut candidates = Vec::new();
    let mut push = |path: PathBuf| {
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    };

    if let Some(runtime_dir) = env
        .xdg_runtime_dir
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        push(runtime_dir.join("docker.sock"));
    }
    if let Some(home) = env.home.as_deref().filter(|p| !p.as_os_str().is_empty()) {
        push(home.join(".docker/run/docker.sock"));
        push(home.join(".orbstack/run/docker.sock"));
        push(home.join(".colima/default/docker.sock"));
    }
    push(PathBuf::from(DEFAULT_DOCKER_SOCKET));
    if let Some(home) = env.home.as_deref().filter(|p| !p.as_os_str().is_empty()) {
        push(home.join(".rd/docker.sock"));
    }
    candidates
}

/// Resolves the host Docker Unix socket using injected `env` and probes, failing closed on
/// unsupported `DOCKER_HOST` values or when `/var/run/docker.sock` exists on disk but fails
/// ownership or liveness checks.
pub fn resolve_docker_socket_with<F, P>(
    env: &DockerSocketEnv,
    usable: F,
    present_on_disk: P,
) -> Result<PathBuf, String>
where
    F: Fn(&Path) -> bool,
    P: Fn(&Path) -> bool,
{
    if let Some(raw) = env
        .docker_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_docker_host_unix(raw).ok_or_else(|| {
            format!(
                "unsupported DOCKER_HOST {raw:?}: only local absolute unix:///... sockets are supported"
            )
        });
    }
    if let Some(found) = docker_socket_candidates(env)
        .into_iter()
        .find(|candidate| usable(candidate))
    {
        return Ok(found);
    }
    let default = PathBuf::from(DEFAULT_DOCKER_SOCKET);
    if present_on_disk(&default) {
        return Err(format!(
            "no usable Docker socket found: {} exists on disk but failed ownership or liveness checks",
            default.display()
        ));
    }
    Ok(default)
}

/// Resolves the live Docker Unix socket on the host using the current daemon's environment.
pub fn resolve_docker_socket() -> Result<PathBuf, String> {
    let env = DockerSocketEnv::from_process();
    let euid = current_euid(&env);
    let unmapped_root = unmapped_root_uid();
    resolve_docker_socket_with(
        &env,
        |path| is_usable_unix_socket(path, euid, unmapped_root),
        |path| std::fs::symlink_metadata(path).is_ok(),
    )
}

#[cfg(target_os = "linux")]
fn current_euid(_env: &DockerSocketEnv) -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Format: Uid:\t<real>\t<effective>\t<saved>\t<fs>
            return rest.split_whitespace().nth(1)?.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "linux")))]
fn current_euid(env: &DockerSocketEnv) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    env.home
        .as_deref()
        .and_then(|home| std::fs::metadata(home).ok())
        .map(|meta| meta.uid())
}

#[cfg(not(unix))]
fn current_euid(_env: &DockerSocketEnv) -> Option<u32> {
    None
}

#[cfg(target_os = "linux")]
fn unmapped_root_uid() -> Option<u32> {
    let uid_map = std::fs::read_to_string("/proc/self/uid_map").ok()?;
    let overflow_uid = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .unwrap_or(65534);
    let mut saw_entry = false;
    let mut maps_root_to_zero = false;
    for line in uid_map.lines() {
        let mut cols = line.split_whitespace();
        let (Some(inside), Some(outside), Some(len)) = (cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let (Ok(inside), Ok(outside), Ok(len)) = (
            inside.parse::<u32>(),
            outside.parse::<u32>(),
            len.parse::<u32>(),
        ) else {
            continue;
        };
        saw_entry = true;
        if inside == 0 && outside == 0 && len > 0 {
            maps_root_to_zero = true;
        }
    }
    (saw_entry && !maps_root_to_zero).then_some(overflow_uid)
}

#[cfg(not(target_os = "linux"))]
fn unmapped_root_uid() -> Option<u32> {
    None
}

#[cfg(unix)]
fn is_trusted_system_socket(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/var/run/docker.sock" | "/run/docker.sock")
    )
}

#[cfg(unix)]
fn owner_allowed(uid: u32, current_uid: Option<u32>) -> bool {
    uid == 0 || current_uid == Some(uid)
}

#[cfg(unix)]
fn is_usable_unix_socket(
    path: &Path,
    current_uid: Option<u32>,
    unmapped_root: Option<u32>,
) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    let Ok(link_meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if link_meta.file_type().is_symlink() {
        let link_uid = link_meta.uid();
        if !owner_allowed(link_uid, current_uid)
            && !(is_trusted_system_socket(path) && unmapped_root == Some(link_uid))
        {
            return false;
        }
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.file_type().is_socket() {
        return false;
    }
    let uid = meta.uid();
    let mode = meta.mode();
    let owned = owner_allowed(uid, current_uid)
        || (is_trusted_system_socket(path) && unmapped_root == Some(uid) && (mode & 0o002) == 0);
    if !owned {
        return false;
    }
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

#[cfg(not(unix))]
fn is_usable_unix_socket(
    _path: &Path,
    _current_uid: Option<u32>,
    _unmapped_root: Option<u32>,
) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_host_takes_precedence_and_fails_closed_on_non_unix() {
        let valid_env = DockerSocketEnv {
            docker_host: Some("unix:///tmp/custom-docker.sock".into()),
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        assert_eq!(
            resolve_docker_socket_with(&valid_env, |_| false, |_| false).unwrap(),
            PathBuf::from("/tmp/custom-docker.sock")
        );

        let tcp_env = DockerSocketEnv {
            docker_host: Some("tcp://127.0.0.1:2375".into()),
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        let err = resolve_docker_socket_with(&tcp_env, |_| true, |_| false).unwrap_err();
        assert!(err.contains("unsupported DOCKER_HOST"), "{err}");
    }

    #[test]
    fn candidate_priority_prefers_rootless_then_desktop_then_system_default() {
        let env = DockerSocketEnv {
            docker_host: None,
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        let list = docker_socket_candidates(&env);
        assert_eq!(
            list,
            vec![
                PathBuf::from("/run/user/1000/docker.sock"),
                PathBuf::from("/home/alice/.docker/run/docker.sock"),
                PathBuf::from("/home/alice/.orbstack/run/docker.sock"),
                PathBuf::from("/home/alice/.colima/default/docker.sock"),
                PathBuf::from("/var/run/docker.sock"),
                PathBuf::from("/home/alice/.rd/docker.sock"),
            ]
        );

        let found = resolve_docker_socket_with(
            &env,
            |p| p == Path::new("/home/alice/.colima/default/docker.sock"),
            |_| true,
        )
        .unwrap();
        assert_eq!(
            found,
            PathBuf::from("/home/alice/.colima/default/docker.sock")
        );
    }

    #[test]
    fn rejects_unusable_default_socket_on_disk_and_returns_default_when_absent() {
        let env = DockerSocketEnv::default();
        let err = resolve_docker_socket_with(&env, |_| false, |_| true).unwrap_err();
        assert!(err.contains("no usable Docker socket found"), "{err}");

        let fallback = resolve_docker_socket_with(&env, |_| false, |_| false).unwrap();
        assert_eq!(fallback, PathBuf::from(DEFAULT_DOCKER_SOCKET));
    }

    #[cfg(unix)]
    #[test]
    fn live_unix_listener_is_discovered_on_host() {
        let base = std::env::temp_dir().join(format!("sw-docker-sock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let runtime = base.join("xdg");
        std::fs::create_dir_all(&runtime).unwrap();
        let sock = runtime.join("docker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let env = DockerSocketEnv {
            docker_host: None,
            xdg_runtime_dir: Some(runtime),
            home: Some(base.clone()),
        };
        let euid = current_euid(&env);
        let resolved = resolve_docker_socket_with(
            &env,
            |p| is_usable_unix_socket(p, euid, None),
            |p| std::fs::symlink_metadata(p).is_ok(),
        )
        .unwrap();
        assert_eq!(resolved, sock);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn host_socket_resolution_honors_explicit_resolves_omitted_docker_and_enforces_forbidden() {
        let id = InstanceId::new("docker").expect("id");
        let forbidden = Forbidden {
            socket: Some(PathBuf::from("/run/sw/sw-api.sock")),
            state: Some(PathBuf::from("/var/lib/sw")),
        };

        let omitted = [AllowedSocket {
            path: PathBuf::from(DEFAULT_DOCKER_SOCKET),
            auto_docker: true,
        }];
        let resolved = resolve_allowed_socket_with(
            &id,
            &omitted,
            Path::new(DEFAULT_DOCKER_SOCKET),
            &forbidden,
            || Ok(PathBuf::from("/run/user/1000/docker.sock")),
        )
        .expect("omitted docker socket resolves on host");
        assert_eq!(resolved, PathBuf::from("/run/user/1000/docker.sock"));

        let err = resolve_allowed_socket_with(
            &id,
            &omitted,
            Path::new(DEFAULT_DOCKER_SOCKET),
            &forbidden,
            || Ok(PathBuf::from("/run/sw/sw-api.sock")),
        )
        .expect_err("must refuse forbidden resolved socket");
        assert!(matches!(err, SocketResolutionError::Refused(_)));

        let err = resolve_allowed_socket_with(
            &id,
            &omitted,
            Path::new(DEFAULT_DOCKER_SOCKET),
            &forbidden,
            || Err("unsupported DOCKER_HOST".into()),
        )
        .expect_err("must surface discovery error");
        assert!(matches!(err, SocketResolutionError::Unavailable { .. }));

        let explicit = [AllowedSocket {
            path: PathBuf::from("/tmp/custom.sock"),
            auto_docker: false,
        }];
        let kept = resolve_allowed_socket_with(
            &id,
            &explicit,
            Path::new("/tmp/custom.sock"),
            &forbidden,
            || panic!("explicit socket must not invoke auto discovery"),
        )
        .expect("explicit socket passes");
        assert_eq!(kept, PathBuf::from("/tmp/custom.sock"));

        let err = resolve_allowed_socket_with(
            &id,
            &explicit,
            Path::new(DEFAULT_DOCKER_SOCKET),
            &forbidden,
            || Ok(PathBuf::from("/tmp/other.sock")),
        )
        .expect_err("unlisted socket refused");
        assert!(matches!(err, SocketResolutionError::Refused(_)));
    }
}
