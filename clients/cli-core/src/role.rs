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
    let lookup = |k: &str| std::env::var(k).ok();
    let reader = |p: &Path| std::fs::read(p);
    let opts = RoleOptions {
        goos: go_os(),
        lookup_env: &lookup,
        read_file: &reader,
        marker_path: Path::new(MARKER_PATH),
    };
    detect(&opts)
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

/// Inspects `/etc/somewhere/role` safely on Linux using `O_NOFOLLOW` without unsafe code.
#[cfg(target_os = "linux")]
pub fn inspect_host_marker(marker_path: &Path) -> CliResult<HostMarkerStatus> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let flags =
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(
        rustix::fs::CWD,
        marker_path,
        flags,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(HostMarkerStatus::Absent),
        Err(rustix::io::Errno::LOOP) => {
            return Ok(HostMarkerStatus::Invalid(format!(
                "{} must not be a symlink",
                marker_path.display()
            )));
        }
        Err(e) => {
            return Err(CliError::new(
                "SW_ROLE_MARKER_READ",
                format!(
                    "open {}: {}",
                    marker_path.display(),
                    std::io::Error::from_raw_os_error(e.raw_os_error())
                ),
            ));
        }
    };
    let file = std::fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| CliError::new("SW_ROLE_MARKER_READ", e.to_string()))?;
    if !meta.is_file() {
        return Ok(HostMarkerStatus::Invalid(format!(
            "{} is not a regular file",
            marker_path.display()
        )));
    }
    if meta.uid() != 0 {
        return Ok(HostMarkerStatus::Invalid(format!(
            "{} must be owned by root (uid 0), got uid {}",
            marker_path.display(),
            meta.uid()
        )));
    }
    if meta.mode() & 0o022 != 0 {
        return Ok(HostMarkerStatus::Invalid(format!(
            "{} has group/world write bits ({:o})",
            marker_path.display(),
            meta.mode() & 0o777
        )));
    }
    let mut buf = Vec::new();
    file.take(64)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::new("SW_ROLE_MARKER_READ", e.to_string()))?;
    let text = String::from_utf8_lossy(&buf);
    match Role::parse(&text) {
        Some(Role::Host) => Ok(HostMarkerStatus::PresentHost),
        Some(Role::Guest) => Ok(HostMarkerStatus::Guest),
        None => Ok(HostMarkerStatus::Invalid(format!(
            "{} holds unrecognized role {:?}",
            marker_path.display(),
            text.trim()
        ))),
    }
}

/// Atomically installs the root-owned `/etc/somewhere/role` host marker on Linux using
/// `renameat2(RENAME_NOREPLACE)`, refusing to overwrite an existing `guest` or invalid marker.
#[cfg(target_os = "linux")]
pub fn install_host_marker(marker_path: &Path) -> CliResult<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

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

    let parent = marker_path.parent().unwrap_or_else(|| Path::new("/"));
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .map_err(|e| CliError::new("SW_ROLE_MARKER_WRITE", e.to_string()))?;
    }
    let parent_meta = std::fs::symlink_metadata(parent)
        .map_err(|e| CliError::new("SW_ROLE_MARKER_WRITE", e.to_string()))?;
    if !parent_meta.is_dir() || parent_meta.file_type().is_symlink() {
        return Err(CliError::new(
            "SW_ROLE_MARKER_INVALID",
            format!("{} must be a real directory", parent.display()),
        ));
    }
    if parent_meta.uid() != 0 || (parent_meta.mode() & 0o022 != 0) {
        return Err(CliError::new(
            "SW_ROLE_MARKER_INVALID",
            format!(
                "{} must be root-owned without group/world write bits",
                parent.display()
            ),
        ));
    }

    let mut tmp = tempfile::Builder::new()
        .prefix(".role-")
        .tempfile_in(parent)
        .map_err(|e| CliError::new("SW_ROLE_MARKER_WRITE", e.to_string()))?;
    tmp.write_all(b"host\n")
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|e| CliError::new("SW_ROLE_MARKER_WRITE", e.to_string()))?;
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o644))
        .map_err(|e| CliError::new("SW_ROLE_MARKER_WRITE", e.to_string()))?;

    let tmp_path = tmp.into_temp_path();
    let src_path: &Path = tmp_path.as_ref();
    let res = rustix::fs::renameat_with(
        rustix::fs::CWD,
        src_path,
        rustix::fs::CWD,
        marker_path,
        rustix::fs::RenameFlags::NOREPLACE,
    );
    match res {
        Ok(()) => {
            let _ = tmp_path.keep();
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        }
        Err(rustix::io::Errno::EXIST) => {
            let _ = tmp_path.close();
            match inspect_host_marker(marker_path)? {
                HostMarkerStatus::PresentHost => Ok(()),
                HostMarkerStatus::Guest => Err(CliError::new(
                    "SW_ROLE_GUEST_REFUSED",
                    format!(
                        "refusing to replace a guest or unknown role marker at {}",
                        marker_path.display()
                    ),
                )),
                HostMarkerStatus::Invalid(reason) => {
                    Err(CliError::new("SW_ROLE_MARKER_INVALID", reason))
                }
                HostMarkerStatus::Absent => Err(CliError::new(
                    "SW_ROLE_MARKER_WRITE",
                    "role marker vanished concurrently",
                )),
            }
        }
        Err(e) => {
            let _ = tmp_path.close();
            Err(CliError::new(
                "SW_ROLE_MARKER_WRITE",
                format!(
                    "install {}: {}",
                    marker_path.display(),
                    std::io::Error::from_raw_os_error(e.raw_os_error())
                ),
            ))
        }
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
}
