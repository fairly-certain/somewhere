//! Host vs guest role detection and Linux `/etc/somewhere/role` marker verification/installation.

use std::fmt;
use std::path::Path;

use crate::error::{CliError, CliResult};
use crate::version::go_os;

/// Path declaring whether a Linux machine acts as a `host` or `guest`.
pub const MARKER_PATH: &str = "/etc/somewhere/role";

/// Process position relative to machine virtualization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Host machine that manages workspaces and virtual machines.
    Host,
    /// Guest machine running inside a managed sandbox/VM.
    Guest,
}

impl Role {
    /// Canonical lowercase role string (`"host"` or `"guest"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Guest => "guest",
        }
    }

    /// Parses `"host"` or `"guest"` case-insensitively.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "host" => Some(Self::Host),
            "guest" => Some(Self::Guest),
            _ => None,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Injectable detection options for hermetic testing.
pub struct RoleOptions<'a> {
    /// Go-style OS name (`"darwin"`, `"linux"`, etc.); defaults to host OS.
    pub goos: &'a str,
    /// Environment variable lookup.
    pub lookup_env: &'a dyn Fn(&str) -> Option<String>,
    /// File reader for the marker path.
    pub read_file: &'a dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
    /// Marker path (defaults to [`MARKER_PATH`]).
    pub marker_path: &'a Path,
}

impl fmt::Debug for RoleOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoleOptions")
            .field("goos", &self.goos)
            .field("marker_path", &self.marker_path)
            .finish_non_exhaustive()
    }
}

/// Detects the current role in exact priority order:
/// `SOMEWHERE_ROLE` -> `/etc/somewhere/role` -> `darwin` (`Host`) -> default (`Guest`).
pub fn detect(opts: &RoleOptions<'_>) -> (Role, &'static str) {
    if let Some(val) = (opts.lookup_env)("SOMEWHERE_ROLE")
        && let Some(role) = Role::parse(&val)
    {
        return (role, "env");
    }
    if let Ok(bytes) = (opts.read_file)(opts.marker_path)
        && let Ok(text) = std::str::from_utf8(&bytes)
        && let Some(role) = Role::parse(text)
    {
        return (role, "marker");
    }
    if opts.goos == "darwin" {
        return (Role::Host, "darwin");
    }
    (Role::Guest, "default")
}

/// Detects the current role from the real process environment.
pub fn current() -> Role {
    current_with_source().0
}

/// Detects the current role and its source (`"env"`, `"marker"`, `"darwin"`, or `"default"`).
pub fn current_with_source() -> (Role, &'static str) {
    current_role_at(Path::new(MARKER_PATH))
}

/// Detects the current role and its source against `marker_path` without blocking on FIFOs
/// or following symlinks on Unix.
pub fn current_role_at(marker_path: &Path) -> (Role, &'static str) {
    let lookup = |k: &str| std::env::var(k).ok();
    let reader = read_marker_safe;
    let opts = RoleOptions {
        goos: go_os(),
        lookup_env: &lookup,
        read_file: &reader,
        marker_path,
    };
    detect(&opts)
}

#[cfg(unix)]
fn read_marker_safe(marker_path: &Path) -> std::io::Result<Vec<u8>> {
    sw_hostfile::read_regular_nofollow_path(marker_path, 16)
}

#[cfg(not(unix))]
fn read_marker_safe(marker_path: &Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(marker_path)
}

/// Inspection state of the Linux `/etc/somewhere/role` host marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMarkerStatus {
    /// Valid root-owned `0644` regular file containing `host\n`.
    PresentHost,
    /// Marker file does not exist yet.
    Absent,
    /// Marker file exists and declares `guest` (must never be overwritten).
    Guest,
    /// Marker file exists but is invalid, wrong permissions/owner, or symlinked.
    Invalid(String),
}

/// Inspects `/etc/somewhere/role` safely on Linux using [`sw_hostfile`] `O_NOFOLLOW` +
/// `O_NONBLOCK` directory-fd traversal without unsafe code.
#[cfg(target_os = "linux")]
pub fn inspect_host_marker(marker_path: &Path) -> CliResult<HostMarkerStatus> {
    let Some(file_name) = marker_path.file_name() else {
        return Ok(HostMarkerStatus::Invalid(format!(
            "{} is not a file path",
            marker_path.display()
        )));
    };
    let parent = marker_path.parent().unwrap_or_else(|| Path::new("/"));
    let dir_fd = match sw_hostfile::open_dir_chain_nofollow(parent, Some(0), false) {
        Ok(Some(fd)) => fd,
        Ok(None) => return Ok(HostMarkerStatus::Absent),
        Err(sw_hostfile::HostFileError::Invalid(msg)) => {
            return Err(CliError::new("SW_ROLE_MARKER_INVALID", msg));
        }
        Err(err) => return Err(CliError::new("SW_ROLE_MARKER_READ", err.to_string())),
    };
    let buf = match sw_hostfile::read_root_regular_at(&dir_fd, file_name, Some(0), 0o644, 16, false)
    {
        Ok(Some(buf)) => buf,
        Ok(None) => return Ok(HostMarkerStatus::Absent),
        Err(sw_hostfile::HostFileError::Symlink(_)) => {
            return Ok(HostMarkerStatus::Invalid(format!(
                "{} must not be a symlink",
                marker_path.display()
            )));
        }
        Err(sw_hostfile::HostFileError::Invalid(_)) => {
            return Ok(HostMarkerStatus::Invalid(format!(
                "{} must be a single regular root-owned file with mode 0644",
                marker_path.display()
            )));
        }
        Err(err) => {
            return Err(CliError::new(
                "SW_ROLE_MARKER_READ",
                format!("open {}: {err}", marker_path.display()),
            ));
        }
    };
    let Ok(text) = std::str::from_utf8(&buf) else {
        return Ok(HostMarkerStatus::Invalid(format!(
            "refusing to replace a guest or unknown role marker at {}",
            marker_path.display()
        )));
    };
    match Role::parse(text) {
        Some(Role::Host) => Ok(HostMarkerStatus::PresentHost),
        Some(Role::Guest) => Ok(HostMarkerStatus::Guest),
        None => Ok(HostMarkerStatus::Invalid(format!(
            "refusing to replace a guest or unknown role marker at {} (got {:?})",
            marker_path.display(),
            text.trim()
        ))),
    }
}

/// Atomically installs the root-owned `/etc/somewhere/role` host marker on Linux using
/// [`sw_hostfile::publish_no_replace_at`], refusing to overwrite an existing `guest` or
/// invalid marker.
#[cfg(target_os = "linux")]
pub fn install_host_marker(marker_path: &Path) -> CliResult<()> {
    if !rustix::process::geteuid().is_root() {
        return Err(CliError::new(
            "SW_ROLE_ROOT_REQUIRED",
            "host role installation requires root",
        ));
    }
    match inspect_host_marker(marker_path)? {
        HostMarkerStatus::PresentHost => return Ok(()),
        HostMarkerStatus::Guest => {
            return Err(CliError::new(
                "SW_ROLE_GUEST_REFUSED",
                format!(
                    "refusing to replace a guest or unknown role marker at {}",
                    marker_path.display()
                ),
            ));
        }
        HostMarkerStatus::Invalid(reason) => {
            return Err(CliError::new("SW_ROLE_MARKER_INVALID", reason));
        }
        HostMarkerStatus::Absent => {}
    }

    let Some(file_name) = marker_path.file_name() else {
        return Err(CliError::new(
            "SW_ROLE_MARKER_INVALID",
            format!("{} is not a file path", marker_path.display()),
        ));
    };
    let parent = marker_path.parent().unwrap_or_else(|| Path::new("/"));
    let dir_fd = sw_hostfile::open_dir_chain_nofollow(parent, Some(0), true)
        .map_err(|err| match err {
            sw_hostfile::HostFileError::Invalid(msg) => {
                CliError::new("SW_ROLE_MARKER_INVALID", msg)
            }
            other => CliError::new("SW_ROLE_MARKER_WRITE", other.to_string()),
        })?
        .ok_or_else(|| {
            CliError::new(
                "SW_ROLE_MARKER_WRITE",
                format!("could not open role directory {}", parent.display()),
            )
        })?;

    let tmp_name = format!(".role-{}", crate::daemon::new_intent_key());
    let installed =
        sw_hostfile::publish_no_replace_at(&dir_fd, file_name, &tmp_name, b"host\n", 0o644)
            .map_err(|err| {
                CliError::new(
                    "SW_ROLE_MARKER_WRITE",
                    format!("install {}: {err}", marker_path.display()),
                )
            })?;
    if installed {
        return Ok(());
    }
    match inspect_host_marker(marker_path)? {
        HostMarkerStatus::PresentHost => Ok(()),
        HostMarkerStatus::Guest => Err(CliError::new(
            "SW_ROLE_GUEST_REFUSED",
            format!(
                "refusing to replace a guest or unknown role marker at {}",
                marker_path.display()
            ),
        )),
        HostMarkerStatus::Invalid(reason) => Err(CliError::new("SW_ROLE_MARKER_INVALID", reason)),
        HostMarkerStatus::Absent => Err(CliError::new(
            "SW_ROLE_MARKER_WRITE",
            "role marker vanished concurrently",
        )),
    }
}

/// Non-Linux stub for `inspect_host_marker`.
#[cfg(not(target_os = "linux"))]
pub fn inspect_host_marker(_marker_path: &Path) -> CliResult<HostMarkerStatus> {
    Ok(HostMarkerStatus::PresentHost)
}

/// Non-Linux stub for `install_host_marker`.
#[cfg(not(target_os = "linux"))]
pub fn install_host_marker(_marker_path: &Path) -> CliResult<()> {
    Err(CliError::new(
        "SW_ROLE_LINUX_ONLY",
        "host role marker installation is only used on Linux hosts",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_follows_exact_precedence() {
        let env_host = |k: &str| (k == "SOMEWHERE_ROLE").then(|| "host".to_owned());
        let env_none = |_: &str| None;
        let read_guest = |_: &Path| Ok(b"guest\n".to_vec());
        let read_missing = |_: &Path| Err(std::io::Error::from(std::io::ErrorKind::NotFound));

        assert_eq!(
            detect(&RoleOptions {
                goos: "linux",
                lookup_env: &env_host,
                read_file: &read_guest,
                marker_path: Path::new(MARKER_PATH),
            }),
            (Role::Host, "env")
        );
        assert_eq!(
            detect(&RoleOptions {
                goos: "darwin",
                lookup_env: &env_none,
                read_file: &read_guest,
                marker_path: Path::new(MARKER_PATH),
            }),
            (Role::Guest, "marker")
        );
        assert_eq!(
            detect(&RoleOptions {
                goos: "darwin",
                lookup_env: &env_none,
                read_file: &read_missing,
                marker_path: Path::new(MARKER_PATH),
            }),
            (Role::Host, "darwin")
        );
        assert_eq!(
            detect(&RoleOptions {
                goos: "linux",
                lookup_env: &env_none,
                read_file: &read_missing,
                marker_path: Path::new(MARKER_PATH),
            }),
            (Role::Guest, "default")
        );
    }

    #[cfg(unix)]
    #[test]
    fn current_role_at_fifo_does_not_block() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fifo = tmp.path().join("role");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo failed: {status}");

        let err = read_marker_safe(&fifo).expect_err("FIFO must be refused without blocking");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let env_none = |_: &str| None;
        let reader = read_marker_safe;
        assert_eq!(
            detect(&RoleOptions {
                goos: "linux",
                lookup_env: &env_none,
                read_file: &reader,
                marker_path: &fifo,
            }),
            (Role::Guest, "default")
        );

        let (role, source) = current_role_at(&fifo);
        if std::env::var_os("SOMEWHERE_ROLE").is_none() {
            let expected = if go_os() == "darwin" {
                (Role::Host, "darwin")
            } else {
                (Role::Guest, "default")
            };
            assert_eq!((role, source), expected);
        }

        let target = tmp.path().join("real-role");
        std::fs::write(&target, b"host\n").expect("write target");
        let link = tmp.path().join("role-link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink role");
        assert!(read_marker_safe(&link).is_err());

        #[cfg(target_os = "linux")]
        {
            let real_dir = tmp.path().join("real-dir");
            std::fs::create_dir(&real_dir).expect("create real-dir");
            std::fs::write(real_dir.join("role"), b"host\n").expect("write dir role");
            let sym_dir = tmp.path().join("sym-dir");
            std::os::unix::fs::symlink(&real_dir, &sym_dir).expect("symlink dir");
            assert!(read_marker_safe(&sym_dir.join("role")).is_err());
        }
    }
}
