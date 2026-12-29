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
    use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
    use std::io::{Error, ErrorKind, Read as _};

    let file_flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    #[cfg(target_os = "linux")]
    let fd = {
        let file_name = marker_path
            .file_name()
            .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "role marker has no file name"))?;
        let parent = marker_path.parent().unwrap_or_else(|| Path::new("/"));
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root = if parent.is_absolute() { "/" } else { "." };
        let mut dir_fd = openat(rustix::fs::CWD, root, dir_flags, Mode::empty())
            .map_err(|e| Error::from_raw_os_error(e.raw_os_error()))?;
        for component in parent.components() {
            if let std::path::Component::Normal(name) = component {
                dir_fd = openat(&dir_fd, name, dir_flags, Mode::empty())
                    .map_err(|e| Error::from_raw_os_error(e.raw_os_error()))?;
            }
        }
        openat(&dir_fd, file_name, file_flags, Mode::empty())
            .map_err(|e| Error::from_raw_os_error(e.raw_os_error()))?
    };
    #[cfg(not(target_os = "linux"))]
    let fd = openat(rustix::fs::CWD, marker_path, file_flags, Mode::empty())
        .map_err(|e| Error::from_raw_os_error(e.raw_os_error()))?;

    let info = fstat(&fd).map_err(|e| Error::from_raw_os_error(e.raw_os_error()))?;
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "role marker is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd).take(17).read_to_end(&mut buf)?;
    if buf.len() > 16 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "role marker exceeds 16 bytes",
        ));
    }
    Ok(buf)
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

/// Inspects `/etc/somewhere/role` safely on Linux using `O_NOFOLLOW` + `O_NONBLOCK`
/// directory-fd traversal without unsafe code.
#[cfg(target_os = "linux")]
pub fn inspect_host_marker(marker_path: &Path) -> CliResult<HostMarkerStatus> {
    use rustix::fs::{Mode, OFlags, fstat, openat};
    use rustix::io::Errno;
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;

    let Some(file_name) = marker_path.file_name() else {
        return Ok(HostMarkerStatus::Invalid(format!(
            "{} is not a file path",
            marker_path.display()
        )));
    };
    let parent = marker_path.parent().unwrap_or_else(|| Path::new("/"));
    let dir_fd = match open_role_dir_chain(parent, false)? {
        Some(fd) => fd,
        None => return Ok(HostMarkerStatus::Absent),
    };
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match openat(&dir_fd, file_name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(HostMarkerStatus::Absent),
        Err(Errno::LOOP) => {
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
    let info = fstat(&fd).map_err(|e| CliError::new("SW_ROLE_MARKER_READ", e.to_string()))?;
    let is_regular =
        rustix::fs::FileType::from_raw_mode(info.st_mode) == rustix::fs::FileType::RegularFile;
    if !is_regular
        || info.st_uid != 0
        || (info.st_mode & 0o7777) != 0o644
        || info.st_nlink != 1
        || info.st_size > 16
    {
        return Ok(HostMarkerStatus::Invalid(format!(
            "{} must be a single regular root-owned file with mode 0644",
            marker_path.display()
        )));
    }
    let file = std::fs::File::from(fd);
    let _ = file.metadata().map(|m| m.ino());
    let mut buf = Vec::new();
    file.take(17)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::new("SW_ROLE_MARKER_READ", e.to_string()))?;
    if buf.len() > 16 {
        return Ok(HostMarkerStatus::Invalid(format!(
            "refusing to replace a guest or unknown role marker at {}",
            marker_path.display()
        )));
    }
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

#[cfg(target_os = "linux")]
fn open_role_dir_chain(dir: &Path, create_leaf: bool) -> CliResult<Option<rustix::fd::OwnedFd>> {
    use rustix::fs::{Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat};
    use rustix::io::Errno;

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur = openat(rustix::fs::CWD, "/", flags, Mode::empty())
        .map_err(|e| CliError::new("SW_ROLE_MARKER_READ", format!("open /: {e}")))?;
    let components: Vec<&std::ffi::OsStr> = dir
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    for (idx, name) in components.iter().enumerate() {
        let is_leaf = idx + 1 == components.len();
        let allow_create = create_leaf && is_leaf;
        let mut created = false;
        let next = match openat(&cur, *name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !allow_create => return Ok(None),
            Err(Errno::NOENT) => {
                match mkdirat(&cur, *name, Mode::from_raw_mode(0o755)) {
                    Ok(()) => created = true,
                    Err(Errno::EXIST) => {}
                    Err(e) => {
                        return Err(CliError::new(
                            "SW_ROLE_MARKER_WRITE",
                            format!("create role directory {}: {e}", name.to_string_lossy()),
                        ));
                    }
                }
                openat(&cur, *name, flags, Mode::empty()).map_err(|e| {
                    CliError::new(
                        "SW_ROLE_MARKER_INVALID",
                        format!(
                            "open role directory {} without redirection: {e}",
                            name.to_string_lossy()
                        ),
                    )
                })?
            }
            Err(e) => {
                return Err(CliError::new(
                    "SW_ROLE_MARKER_INVALID",
                    format!(
                        "open role directory {} without redirection: {e}",
                        name.to_string_lossy()
                    ),
                ));
            }
        };
        let info = fstat(&next)
            .map_err(|e| CliError::new("SW_ROLE_MARKER_READ", format!("stat role dir: {e}")))?;
        if info.st_uid != 0 || (info.st_mode & 0o022) != 0 {
            return Err(CliError::new(
                "SW_ROLE_MARKER_INVALID",
                format!(
                    "role directory {} must be root-owned and not writable by other accounts",
                    name.to_string_lossy()
                ),
            ));
        }
        if created {
            fchmod(&next, Mode::from_raw_mode(0o755))
                .map_err(|e| CliError::new("SW_ROLE_MARKER_WRITE", format!("chmod dir: {e}")))?;
            fsync(&cur)
                .map_err(|e| CliError::new("SW_ROLE_MARKER_WRITE", format!("sync parent: {e}")))?;
        } else if (info.st_mode & 0o111) != 0o111 {
            return Err(CliError::new(
                "SW_ROLE_MARKER_INVALID",
                format!(
                    "role directory {} must permit public traversal",
                    name.to_string_lossy()
                ),
            ));
        }
        cur = next;
    }
    Ok(Some(cur))
}

/// Atomically installs the root-owned `/etc/somewhere/role` host marker on Linux using
/// `renameat2(RENAME_NOREPLACE)`, refusing to overwrite an existing `guest` or invalid marker.
#[cfg(target_os = "linux")]
pub fn install_host_marker(marker_path: &Path) -> CliResult<()> {
    use rustix::fs::{Mode, OFlags, RenameFlags, fchmod, fsync, openat, renameat_with, unlinkat};
    use rustix::io::Errno;
    use std::io::Write as _;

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
    let dir_fd = open_role_dir_chain(parent, true)?.ok_or_else(|| {
        CliError::new(
            "SW_ROLE_MARKER_WRITE",
            format!("could not open role directory {}", parent.display()),
        )
    })?;

    let tmp_name = format!(".role-{}", crate::daemon::new_intent_key());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(&dir_fd, &tmp_name, flags, Mode::from_raw_mode(0o600)).map_err(|e| {
        CliError::new(
            "SW_ROLE_MARKER_WRITE",
            format!("create temporary role marker: {e}"),
        )
    })?;
    let mut file = std::fs::File::from(fd);
    let write_res = file
        .write_all(b"host\n")
        .and_then(|()| {
            fchmod(&file, Mode::from_raw_mode(0o644))
                .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))
        })
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = unlinkat(&dir_fd, &tmp_name, rustix::fs::AtFlags::empty());
        return Err(CliError::new("SW_ROLE_MARKER_WRITE", e.to_string()));
    }

    match renameat_with(
        &dir_fd,
        &tmp_name,
        &dir_fd,
        file_name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {
            fsync(&dir_fd)
                .map_err(|e| CliError::new("SW_ROLE_MARKER_WRITE", format!("sync dir: {e}")))?;
            Ok(())
        }
        Err(Errno::EXIST) => {
            let _ = unlinkat(&dir_fd, &tmp_name, rustix::fs::AtFlags::empty());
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
            let _ = unlinkat(&dir_fd, &tmp_name, rustix::fs::AtFlags::empty());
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

    #[cfg(unix)]
    #[test]
    fn current_role_at_fifo_does_not_block() {
        use rustix::fs::{FileType, Mode, OFlags, mknodat, openat};

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir_fd = openat(
            rustix::fs::CWD,
            tmp.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("open tempdir");
        mknodat(
            &dir_fd,
            "role",
            FileType::Fifo,
            Mode::from_raw_mode(0o644),
            0,
        )
        .expect("mkfifo role");
        let fifo = tmp.path().join("role");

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
