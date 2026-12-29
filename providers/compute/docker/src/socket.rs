//! Local Docker Engine Unix socket discovery.
//!
//! When an instance's configuration explicitly names `socket`, that path is honored verbatim.
//! When `socket` is omitted and `DOCKER_HOST` is explicitly set (non-empty), `DOCKER_HOST` is
//! enforced fail-closed with no fallback to other sockets: a local absolute `unix:///...` path
//! is returned verbatim (even if missing) and any unsupported scheme (`tcp://`, `ssh://`,
//! relative path) returns [`SocketError::UnsupportedDockerHost`].
//!
//! Otherwise discovery probes the standard rootless and desktop Unix socket locations in
//! deterministic priority order (verifying symlink/socket ownership against `euid` or `root`
//! and a live listener) before falling back to [`crate::DEFAULT_SOCKET`]:
//!
//! 1. `$XDG_RUNTIME_DIR/docker.sock` (rootless Docker on Linux)
//! 2. `$HOME/.docker/run/docker.sock` (Docker Desktop on macOS/Linux)
//! 3. `$HOME/.orbstack/run/docker.sock` (OrbStack on macOS)
//! 4. `$HOME/.colima/default/docker.sock` (Colima on macOS/Linux)
//! 5. `/var/run/docker.sock` (system daemon default)
//! 6. `$HOME/.rd/docker.sock` (Rancher Desktop in Moby mode on macOS/Linux)

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use crate::DEFAULT_SOCKET;

/// Callback used by lazy socket discovery to probe for a live Docker Engine socket.
pub type SocketResolver = Arc<dyn Fn() -> Result<PathBuf, SocketError> + Send + Sync>;

/// How an instance resolves its Docker Engine Unix socket.
///
/// An explicit `socket` in configuration is always honored verbatim. When `socket` is omitted,
/// [`SocketSource::Lazy`] defers discovery until readiness, inventory, or operation calls and
/// caches a discovered path only once an exchange against it succeeds, re-running discovery after
/// any transport failure so starting Docker later automatically recovers.
#[derive(Clone)]
pub enum SocketSource {
    /// Explicit path from instance configuration.
    Explicit(PathBuf),
    /// Lazy auto-discovery when configuration omits `socket`.
    Lazy {
        resolver: SocketResolver,
        cached: Arc<RwLock<Option<PathBuf>>>,
    },
}

impl fmt::Debug for SocketSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SocketSource::Explicit(path) => f.debug_tuple("Explicit").field(path).finish(),
            SocketSource::Lazy { cached, .. } => f
                .debug_struct("Lazy")
                .field(
                    "cached",
                    &*cached.read().unwrap_or_else(PoisonError::into_inner),
                )
                .finish_non_exhaustive(),
        }
    }
}

impl SocketSource {
    /// Uses an explicit socket path verbatim.
    pub fn explicit(path: PathBuf) -> Self {
        SocketSource::Explicit(path)
    }

    /// Defers discovery to `resolver` on demand.
    pub fn lazy(resolver: SocketResolver) -> Self {
        SocketSource::Lazy {
            resolver,
            cached: Arc::new(RwLock::new(None)),
        }
    }

    /// Defers discovery to [`resolve_socket_checked`]`(None)` on demand.
    pub fn lazy_default() -> Self {
        Self::lazy(Arc::new(|| resolve_socket_checked(None)))
    }

    /// Returns the currently cached working socket path, if any.
    pub fn cached_path(&self) -> Option<PathBuf> {
        match self {
            SocketSource::Explicit(path) => Some(path.clone()),
            SocketSource::Lazy { cached, .. } => cached
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }

    /// Returns the explicit path, a previously verified cached path, or runs the lazy resolver.
    pub fn resolve(&self) -> Result<PathBuf, SocketError> {
        match self {
            SocketSource::Explicit(path) => Ok(path.clone()),
            SocketSource::Lazy { resolver, cached } => {
                if let Some(path) = cached
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
                {
                    return Ok(path);
                }
                resolver()
            }
        }
    }

    /// Records `path` as a live working socket for subsequent calls.
    pub fn record_working(&self, path: &Path) {
        if let SocketSource::Lazy { cached, .. } = self {
            *cached.write().unwrap_or_else(PoisonError::into_inner) = Some(path.to_path_buf());
        }
    }

    /// Clears any cached socket path so the next call re-runs lazy discovery.
    pub fn invalidate(&self) {
        if let SocketSource::Lazy { cached, .. } = self {
            *cached.write().unwrap_or_else(PoisonError::into_inner) = None;
        }
    }

    /// Best-known socket path for TTY attach or request metadata.
    pub fn current_path(&self) -> PathBuf {
        self.cached_path()
            .or_else(|| self.resolve().ok())
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET))
    }

    /// Human-readable socket description for error messages.
    pub fn current_display(&self) -> String {
        match self {
            SocketSource::Explicit(path) => path.display().to_string(),
            SocketSource::Lazy { cached, .. } => cached
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<auto>".to_owned()),
        }
    }

    pub(crate) fn resolve_for_request(&self, delegated: bool) -> Result<PathBuf, SocketError> {
        if delegated {
            Ok(self
                .cached_path()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET)))
        } else {
            self.resolve()
        }
    }

    pub(crate) fn unanswered_socket_label(
        &self,
        delegated: bool,
        socket: &Path,
        source: &sw_compute::ProcessError,
    ) -> String {
        if delegated {
            match source {
                sw_compute::ProcessError::Io { program, .. } => program.clone(),
                _ => self.current_display(),
            }
        } else {
            socket.display().to_string()
        }
    }

    pub(crate) fn finish_request(&self, delegated: bool, socket: &Path, ok: bool) {
        if !delegated {
            if ok {
                self.record_working(socket);
            } else {
                self.invalidate();
            }
        }
    }
}

/// Failure resolving the Docker Engine socket from environment configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SocketError {
    /// `DOCKER_HOST` was set to a scheme or path this Unix-socket provider does not support.
    #[error(
        "unsupported DOCKER_HOST {value:?}: only local absolute unix:///... sockets are supported"
    )]
    UnsupportedDockerHost { value: String },
    /// Auto-discovery found no usable socket and [`DEFAULT_SOCKET`] exists on disk but failed
    /// ownership, symlink, or liveness checks.
    #[error(
        "no usable Docker socket found: {rejected} exists on disk but failed ownership or liveness checks"
    )]
    NoUsableSocket { rejected: PathBuf },
}

/// Environment inputs consulted during default Docker socket discovery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocketEnv {
    pub docker_host: Option<String>,
    pub xdg_runtime_dir: Option<PathBuf>,
    pub home: Option<PathBuf>,
}

impl SocketEnv {
    /// Reads `DOCKER_HOST`, `XDG_RUNTIME_DIR` and `HOME` from the current process environment.
    pub fn from_process() -> Self {
        Self {
            docker_host: std::env::var("DOCKER_HOST").ok(),
            xdg_runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
            home: std::env::var_os("HOME").map(PathBuf::from),
        }
    }
}

/// Extracts a local absolute Unix socket path from a `DOCKER_HOST` value such as
/// `unix:///run/user/1000/docker.sock`. Non-Unix schemes (`tcp://`, `ssh://`, etc.), empty
/// paths, and relative paths return `None`.
pub fn parse_docker_host_unix(value: &str) -> Option<PathBuf> {
    let trimmed = value.trim();
    let rest = trimmed.strip_prefix("unix://")?;
    if rest.starts_with('/') && rest.len() > 1 {
        Some(PathBuf::from(rest))
    } else {
        None
    }
}

/// Ordered, deduplicated Unix socket candidates for default discovery under `env`.
///
/// When `DOCKER_HOST` is explicitly set (non-empty), no other candidates are included so
/// callers never silently fall through to `/var/run/docker.sock`.
pub fn socket_candidates(env: &SocketEnv) -> Vec<PathBuf> {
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
    push(PathBuf::from(DEFAULT_SOCKET));
    if let Some(home) = env.home.as_deref().filter(|p| !p.as_os_str().is_empty()) {
        push(home.join(".rd/docker.sock"));
    }
    candidates
}

/// Resolves the engine Unix socket using injected `env`, a `usable` probe, and a
/// `present_on_disk` probe, failing closed on unsupported `DOCKER_HOST` values or when
/// [`DEFAULT_SOCKET`] exists on disk and failed `usable`.
///
/// - An explicit `configured` socket is always returned verbatim without consulting `env` or
///   probes.
/// - A non-empty `env.docker_host` is honored fail-closed with zero fallback: valid
///   `unix:///...` paths return `Ok(path)` verbatim even when absent, and unsupported schemes
///   return `Err(SocketError::UnsupportedDockerHost)`.
/// - Otherwise the first candidate in [`socket_candidates`] for which `usable` returns `true`
///   is selected. If none are usable and `present_on_disk(DEFAULT_SOCKET)` is `true`, returns
///   `Err(SocketError::NoUsableSocket)` so auto-discovery NEVER falls back to a rejected
///   `/var/run/docker.sock`. Only when `DEFAULT_SOCKET` does not exist on disk at all does it
///   return `Ok(PathBuf::from(DEFAULT_SOCKET))`.
pub fn resolve_socket_checked_with_probe<F, P>(
    configured: Option<&Path>,
    env: &SocketEnv,
    usable: F,
    present_on_disk: P,
) -> Result<PathBuf, SocketError>
where
    F: Fn(&Path) -> bool,
    P: Fn(&Path) -> bool,
{
    if let Some(explicit) = configured {
        return Ok(explicit.to_path_buf());
    }
    if let Some(raw) = env
        .docker_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_docker_host_unix(raw).ok_or_else(|| SocketError::UnsupportedDockerHost {
            value: raw.to_owned(),
        });
    }
    if let Some(found) = socket_candidates(env)
        .into_iter()
        .find(|candidate| usable(candidate))
    {
        return Ok(found);
    }
    let default = PathBuf::from(DEFAULT_SOCKET);
    if present_on_disk(&default) {
        return Err(SocketError::NoUsableSocket { rejected: default });
    }
    Ok(default)
}

/// Resolves the engine Unix socket using injected `env` and an `exists` probe, failing closed
/// on unsupported `DOCKER_HOST` values.
pub fn resolve_socket_checked_with<F>(
    configured: Option<&Path>,
    env: &SocketEnv,
    exists: F,
) -> Result<PathBuf, SocketError>
where
    F: Fn(&Path) -> bool,
{
    resolve_socket_checked_with_probe(configured, env, exists, |_| false)
}

fn error_fallback_path(err: &SocketError) -> PathBuf {
    match err {
        SocketError::UnsupportedDockerHost { .. } => {
            PathBuf::from("/dev/null/unsupported-docker-host")
        }
        SocketError::NoUsableSocket { .. } => PathBuf::from("/dev/null/no-usable-docker-socket"),
    }
}

/// Resolves the engine Unix socket using injected `env` and an `exists` probe.
///
/// Prefer [`resolve_socket_checked_with_probe`] to distinguish unsupported `DOCKER_HOST` values
/// and rejected `/var/run/docker.sock` paths.
pub fn resolve_socket_with<F>(configured: Option<&Path>, env: &SocketEnv, exists: F) -> PathBuf
where
    F: Fn(&Path) -> bool,
{
    resolve_socket_checked_with(configured, env, exists)
        .unwrap_or_else(|err| error_fallback_path(&err))
}

fn path_present_on_disk(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

#[cfg(unix)]
mod euid {
    #[allow(unsafe_code)]
    pub(super) fn current_euid() -> u32 {
        // SAFETY: POSIX geteuid(2) is thread-safe, takes no arguments, never fails, and has no preconditions.
        unsafe { libc::geteuid() }
    }
}

#[cfg(unix)]
fn current_euid() -> Option<u32> {
    Some(euid::current_euid())
}

#[cfg(any(target_os = "linux", test))]
const DEFAULT_OVERFLOW_UID: u32 = 65534;

#[cfg(unix)]
fn is_trusted_system_socket_path(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/var/run/docker.sock" | "/run/docker.sock")
    )
}

/// Parses `/proc/self/uid_map` lines (`<inside> <outside> <length>`) and returns `Some(overflow_uid)`
/// when the process runs inside a Linux user namespace where host UID 0 is not mapped to inside
/// UID 0 (for example, `bwrap` Tier-1 confinement with `1000 0 1` or `1000 1000 1`, or `unshare -r`
/// with `0 1000 1`). In such a namespace, host root-owned files such as `/var/run/docker.sock`
/// stat with `st_uid == overflow_uid` (`65534` by default).
#[cfg(any(target_os = "linux", test))]
fn parse_unmapped_root_uid(uid_map: &str, overflow_uid: u32) -> Option<u32> {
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

#[cfg(target_os = "linux")]
fn unmapped_root_uid() -> Option<u32> {
    let uid_map = std::fs::read_to_string("/proc/self/uid_map").ok()?;
    let overflow_uid = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|raw| raw.trim().parse::<u32>().ok())
        .unwrap_or(DEFAULT_OVERFLOW_UID);
    parse_unmapped_root_uid(&uid_map, overflow_uid)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn unmapped_root_uid() -> Option<u32> {
    None
}

#[cfg(unix)]
fn owner_allowed(uid: u32, current_uid: Option<u32>) -> bool {
    uid == 0 || current_uid == Some(uid)
}

/// Checks whether a socket (or symlink to it) at `path` has an allowed owner UID.
///
/// Outside a user namespace, only root (`0`) and `current_uid` are admitted. Inside a Linux user
/// namespace where host root is unmapped (`unmapped_root_uid == Some(overflow_uid)`), the kernel
/// reports host root-owned system sockets (`/var/run/docker.sock`, `/run/docker.sock`) as
/// `overflow_uid` (`65534`); allow that overflow UID strictly on those trusted system socket paths
/// while continuing to reject other foreign UIDs and non-system paths.
#[cfg(unix)]
fn owner_allowed_for_path(
    uid: u32,
    current_uid: Option<u32>,
    path: &Path,
    unmapped_root_uid: Option<u32>,
) -> bool {
    owner_allowed(uid, current_uid)
        || (is_trusted_system_socket_path(path) && unmapped_root_uid == Some(uid))
}

#[cfg(unix)]
fn socket_mode_and_owner_allowed(
    uid: u32,
    mode: u32,
    current_uid: Option<u32>,
    path: &Path,
    unmapped_root_uid: Option<u32>,
) -> bool {
    if owner_allowed(uid, current_uid) {
        return true;
    }
    // When ownership is admitted via the user-namespace overflow UID, require both a trusted
    // system socket path and a non-world-writable socket mode (`o-w`).
    is_trusted_system_socket_path(path) && unmapped_root_uid == Some(uid) && (mode & 0o002) == 0
}

#[cfg(unix)]
fn is_trusted_unix_socket_in_context(
    path: &Path,
    current_uid: Option<u32>,
    unmapped_root_uid: Option<u32>,
) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    let Ok(link_meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let socket_meta = if link_meta.file_type().is_symlink() {
        if !owner_allowed_for_path(link_meta.uid(), current_uid, path, unmapped_root_uid) {
            return false;
        }
        let Ok(target_meta) = std::fs::metadata(path) else {
            return false;
        };
        if !target_meta.file_type().is_socket() {
            return false;
        }
        target_meta
    } else {
        if !link_meta.file_type().is_socket() {
            return false;
        }
        link_meta
    };
    if !socket_mode_and_owner_allowed(
        socket_meta.uid(),
        socket_meta.mode(),
        current_uid,
        path,
        unmapped_root_uid,
    ) {
        return false;
    }
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

#[cfg(unix)]
fn is_trusted_unix_socket_for_uid(path: &Path, current_uid: Option<u32>) -> bool {
    is_trusted_unix_socket_in_context(path, current_uid, unmapped_root_uid())
}

#[cfg(unix)]
fn is_unix_socket(path: &Path) -> bool {
    is_trusted_unix_socket_for_uid(path, current_euid())
}

#[cfg(not(unix))]
fn is_unix_socket(path: &Path) -> bool {
    path.exists()
}

/// Resolves the engine Unix socket against the current process environment and filesystem,
/// returning an error if `DOCKER_HOST` names an unsupported scheme or if `/var/run/docker.sock`
/// exists on disk and failed ownership/liveness checks.
pub fn resolve_socket_checked(configured: Option<&Path>) -> Result<PathBuf, SocketError> {
    resolve_socket_checked_with_probe(
        configured,
        &SocketEnv::from_process(),
        is_unix_socket,
        path_present_on_disk,
    )
}

/// Resolves the engine Unix socket against the current process environment and filesystem.
pub fn resolve_socket(configured: Option<&Path>) -> PathBuf {
    resolve_socket_checked(configured).unwrap_or_else(|err| error_fallback_path(&err))
}

/// Discovers the default engine Unix socket when configuration omits `socket`.
pub fn default_socket() -> PathBuf {
    resolve_socket(None)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn auto_env() -> SocketEnv {
        SocketEnv {
            docker_host: None,
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        }
    }

    #[test]
    fn parses_only_absolute_unix_docker_host_values() {
        assert_eq!(
            parse_docker_host_unix("unix:///run/user/1000/docker.sock"),
            Some(PathBuf::from("/run/user/1000/docker.sock"))
        );
        assert_eq!(
            parse_docker_host_unix("  unix:///Users/alice/.colima/default/docker.sock  "),
            Some(PathBuf::from("/Users/alice/.colima/default/docker.sock"))
        );
        for ignored in [
            "",
            "unix://",
            "unix:///",
            "unix://relative/docker.sock",
            "tcp://127.0.0.1:2375",
            "ssh://user@host",
            "/var/run/docker.sock",
        ] {
            assert_eq!(parse_docker_host_unix(ignored), None, "{ignored:?}");
        }
    }

    #[test]
    fn candidate_order_is_deterministic_and_includes_orbstack() {
        assert_eq!(
            socket_candidates(&auto_env()),
            vec![
                PathBuf::from("/run/user/1000/docker.sock"),
                PathBuf::from("/home/alice/.docker/run/docker.sock"),
                PathBuf::from("/home/alice/.orbstack/run/docker.sock"),
                PathBuf::from("/home/alice/.colima/default/docker.sock"),
                PathBuf::from("/var/run/docker.sock"),
                PathBuf::from("/home/alice/.rd/docker.sock"),
            ]
        );

        // Explicit unix DOCKER_HOST yields ONLY that candidate (no fallthrough).
        let explicit_env = SocketEnv {
            docker_host: Some("unix:///custom/from-env/docker.sock".into()),
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        assert_eq!(
            socket_candidates(&explicit_env),
            vec![PathBuf::from("/custom/from-env/docker.sock")]
        );

        // Unsupported non-unix DOCKER_HOST yields no fallback candidates.
        let tcp_env = SocketEnv {
            docker_host: Some("tcp://127.0.0.1:2375".into()),
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        assert!(socket_candidates(&tcp_env).is_empty());

        // Whitespace-only DOCKER_HOST behaves as unset.
        let blank = SocketEnv {
            docker_host: Some("   ".into()),
            xdg_runtime_dir: Some(PathBuf::new()),
            home: Some(PathBuf::new()),
        };
        assert_eq!(
            socket_candidates(&blank),
            vec![PathBuf::from("/var/run/docker.sock")]
        );
    }

    #[test]
    fn explicit_config_socket_is_always_honored_verbatim() {
        let env = SocketEnv {
            docker_host: Some("tcp://127.0.0.1:2375".into()),
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        let explicit = Path::new("/explicit/missing/docker.sock");
        assert_eq!(
            resolve_socket_checked_with(Some(explicit), &env, |_| true),
            Ok(PathBuf::from("/explicit/missing/docker.sock"))
        );
        assert_eq!(
            resolve_socket_checked_with(Some(explicit), &env, |_| false),
            Ok(PathBuf::from("/explicit/missing/docker.sock"))
        );
    }

    #[test]
    fn explicit_docker_host_fails_closed_without_falling_through() {
        // Missing explicit unix DOCKER_HOST MUST NOT fall through to /var/run/docker.sock.
        let missing_env = SocketEnv {
            docker_host: Some("unix:///missing/docker.sock".into()),
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        assert_eq!(
            resolve_socket_checked_with(None, &missing_env, |p| p == Path::new(DEFAULT_SOCKET)),
            Ok(PathBuf::from("/missing/docker.sock"))
        );

        // Unsupported scheme (tcp://) refuses cleanly instead of falling back.
        let tcp_env = SocketEnv {
            docker_host: Some("tcp://127.0.0.1:2375".into()),
            xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
            home: Some(PathBuf::from("/home/alice")),
        };
        let err = resolve_socket_checked_with(None, &tcp_env, |_| true)
            .expect_err("tcp DOCKER_HOST must fail closed");
        assert!(err.to_string().contains("DOCKER_HOST"));
        assert!(err.to_string().contains("tcp://127.0.0.1:2375"));
    }

    #[test]
    fn resolution_walks_candidates_in_priority_order_and_falls_back_to_default() {
        let env = auto_env();
        let all = [
            "/run/user/1000/docker.sock",
            "/home/alice/.docker/run/docker.sock",
            "/home/alice/.orbstack/run/docker.sock",
            "/home/alice/.colima/default/docker.sock",
            "/var/run/docker.sock",
            "/home/alice/.rd/docker.sock",
        ];
        // Drop candidates from the front one by one and verify each tier wins next.
        for drop in 0..all.len() {
            let present: BTreeSet<PathBuf> = all[drop..].iter().map(PathBuf::from).collect();
            assert_eq!(
                resolve_socket_checked_with(None, &env, |p| present.contains(p)),
                Ok(PathBuf::from(all[drop])),
                "tier {drop}"
            );
        }
        // When no candidate exists, fall back to DEFAULT_SOCKET.
        assert_eq!(
            resolve_socket_checked_with(None, &env, |_| false),
            Ok(PathBuf::from(DEFAULT_SOCKET))
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_ownership_symlink_and_liveness_checks() {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("docker.sock");
        let link_path = dir.path().join("docker-link.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        std::os::unix::fs::symlink(&sock_path, &link_path).expect("symlink");

        let actual_uid = std::fs::metadata(&sock_path).expect("meta").uid();
        let foreign_uid = actual_uid.wrapping_add(1).max(1);

        // Current user's own live socket and symlink are trusted.
        assert!(is_trusted_unix_socket_for_uid(&sock_path, Some(actual_uid)));
        assert!(is_trusted_unix_socket_for_uid(&link_path, Some(actual_uid)));

        // Owner check admits root (uid 0) and rejects foreign non-root UIDs.
        assert!(owner_allowed(0, Some(foreign_uid)));
        assert!(owner_allowed(foreign_uid, Some(foreign_uid)));
        assert!(!owner_allowed(actual_uid.max(1), Some(foreign_uid)));
        if actual_uid != 0 {
            assert!(
                !is_trusted_unix_socket_for_uid(&sock_path, Some(foreign_uid)),
                "socket owned by another non-root UID must be rejected"
            );
            assert!(
                !is_trusted_unix_socket_for_uid(&link_path, Some(foreign_uid)),
                "symlink/target owned by another non-root UID must be rejected"
            );
        }

        // Stale socket file with no live listener is rejected.
        drop(listener);
        assert!(
            !is_trusted_unix_socket_for_uid(&sock_path, Some(actual_uid)),
            "stale socket without a live listener must be skipped"
        );
    }

    #[test]
    fn rejected_default_socket_on_disk_fails_closed_instead_of_falling_back() {
        let env = auto_env();
        // When /var/run/docker.sock exists on disk and failed usable (e.g. foreign UID,
        // dangling symlink, or dead socket), auto-discovery MUST refuse it rather than
        // falling back to DEFAULT_SOCKET.
        let err = resolve_socket_checked_with_probe(
            None,
            &env,
            |_| false,
            |p| p == Path::new(DEFAULT_SOCKET),
        )
        .expect_err("rejected /var/run/docker.sock on disk must fail closed");
        assert_eq!(
            err,
            SocketError::NoUsableSocket {
                rejected: PathBuf::from(DEFAULT_SOCKET),
            }
        );
        assert_eq!(
            error_fallback_path(&err),
            PathBuf::from("/dev/null/no-usable-docker-socket")
        );

        // When /var/run/docker.sock does NOT exist on disk at all, fallback keeps DEFAULT_SOCKET.
        assert_eq!(
            resolve_socket_checked_with_probe(None, &env, |_| false, |_| false),
            Ok(PathBuf::from(DEFAULT_SOCKET))
        );

        // When an earlier candidate IS usable even though /var/run/docker.sock is rejected on disk,
        // the earlier usable socket wins cleanly.
        let orbstack = PathBuf::from("/home/alice/.orbstack/run/docker.sock");
        assert_eq!(
            resolve_socket_checked_with_probe(
                None,
                &env,
                |p| p == orbstack,
                |p| p == Path::new(DEFAULT_SOCKET),
            ),
            Ok(orbstack)
        );

        // When Rancher Desktop's Moby socket IS usable even though /var/run/docker.sock is
        // rejected on disk, Rancher Desktop wins cleanly.
        let rancher = PathBuf::from("/home/alice/.rd/docker.sock");
        assert_eq!(
            resolve_socket_checked_with_probe(
                None,
                &env,
                |p| p == rancher,
                |p| p == Path::new(DEFAULT_SOCKET),
            ),
            Ok(rancher)
        );
    }

    #[cfg(unix)]
    #[test]
    fn current_euid_reads_process_effective_uid_directly() {
        use std::os::unix::fs::MetadataExt as _;

        let uid = current_euid().expect("unix process euid");
        if let Ok(self_meta) = std::fs::metadata("/proc/self") {
            assert_eq!(uid, self_meta.uid());
        }
        assert!(owner_allowed(uid, current_euid()));
        assert!(owner_allowed(0, current_euid()));
    }

    #[cfg(unix)]
    #[test]
    fn userns_unmapped_root_overflow_uid_detection_and_path_gating() {
        // Initial user namespace (host root mapped 1:1): overflow UID is NOT treated as root.
        assert_eq!(
            parse_unmapped_root_uid("         0          0 4294967295\n", 65534),
            None
        );
        // Privileged multi-UID container mapping host root to inside 0: not unmapped.
        assert_eq!(parse_unmapped_root_uid("0 0 65536\n", 65534), None);
        // Empty or unparseable uid_map fails closed.
        assert_eq!(parse_unmapped_root_uid("", 65534), None);
        assert_eq!(parse_unmapped_root_uid("not a map\n", 65534), None);

        // Tier-1 bwrap confinement (`1000 0 1` or `1000 1000 1`) and `unshare -r` (`0 1000 1`):
        // host root (0) is unmapped, so host root-owned sockets stat as overflow UID 65534.
        assert_eq!(
            parse_unmapped_root_uid("      1000          0          1\n", 65534),
            Some(65534)
        );
        assert_eq!(
            parse_unmapped_root_uid("      1000       1000          1\n", 65534),
            Some(65534)
        );
        assert_eq!(
            parse_unmapped_root_uid("         0       1000          1\n", 65534),
            Some(65534)
        );

        let var_run = Path::new("/var/run/docker.sock");
        let run = Path::new("/run/docker.sock");
        let user_path = Path::new("/home/alice/.docker/run/docker.sock");
        let tmp_path = Path::new("/tmp/docker.sock");

        // Inside userns (unmapped_root_uid = Some(65534)), overflow UID 65534 is admitted ONLY on
        // trusted root-owned system socket paths with non-world-writable mode (e.g. 0o660).
        assert!(owner_allowed_for_path(
            65534,
            Some(1000),
            var_run,
            Some(65534)
        ));
        assert!(owner_allowed_for_path(65534, Some(1000), run, Some(65534)));
        assert!(socket_mode_and_owner_allowed(
            65534,
            0o140660,
            Some(1000),
            var_run,
            Some(65534)
        ));
        assert!(socket_mode_and_owner_allowed(
            65534,
            0o140600,
            Some(1000),
            run,
            Some(65534)
        ));

        // World-writable socket owned by overflow UID is still rejected even on trusted path.
        assert!(
            !socket_mode_and_owner_allowed(65534, 0o140666, Some(1000), var_run, Some(65534)),
            "world-writable overflow-UID socket must be rejected"
        );

        // Random other non-root UID (e.g. 1001) is rejected even on trusted paths inside userns.
        assert!(!owner_allowed_for_path(
            1001,
            Some(1000),
            var_run,
            Some(65534)
        ));
        assert!(!socket_mode_and_owner_allowed(
            1001,
            0o140660,
            Some(1000),
            var_run,
            Some(65534)
        ));

        // Non-system paths NEVER admit overflow UID 65534, even inside userns.
        assert!(!owner_allowed_for_path(
            65534,
            Some(1000),
            user_path,
            Some(65534)
        ));
        assert!(!owner_allowed_for_path(
            65534,
            Some(1000),
            tmp_path,
            Some(65534)
        ));

        // Outside userns (unmapped_root_uid = None), UID 65534 (`nobody`) is rejected everywhere.
        assert!(!owner_allowed_for_path(65534, Some(1000), var_run, None));
        assert!(!socket_mode_and_owner_allowed(
            65534,
            0o140660,
            Some(1000),
            var_run,
            None
        ));

        // Verify live untrusted socket under tempdir is rejected even when unmapped_root_uid matches
        // its UID, because tempdir is not a trusted system socket path.
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("docker.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind");
        let actual_uid = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(&sock_path).expect("meta").uid()
        };
        let foreign_uid = actual_uid.wrapping_add(1).max(1);
        if actual_uid != 0 {
            assert!(
                !is_trusted_unix_socket_in_context(&sock_path, Some(foreign_uid), Some(actual_uid)),
                "non-system socket must not be admitted via unmapped_root_uid"
            );
        }
    }
}
