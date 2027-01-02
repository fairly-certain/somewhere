//! Descriptor-relative `O_NOFOLLOW` confinement and file-I/O helpers for `HostdirFileTransfer`.

use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path};

use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RawMode, mkdirat, openat, statat, unlinkat};
use rustix::io::Errno;
use sha2::{Digest as _, Sha256};
use sw_compute::{
    Action, ProviderError, ProviderRefusal, reason, sha256_hex, transfer, validate_transfer_path,
};

use crate::fs::has_forbidden_subpath;

const HASH_BUF_BYTES: usize = 64 * 1024;

pub(crate) struct ConfinedPath<'a> {
    pub(crate) rel: String,
    pub(crate) parents: Vec<&'a str>,
    pub(crate) leaf: &'a str,
}

pub(crate) fn path_unsafe(machine: &str, message: impl Into<String>) -> ProviderError {
    ProviderRefusal::new(transfer::reason::SW_TRANSFER_PATH_UNSAFE, message)
        .action(Action::EXEC)
        .resource(machine)
        .into()
}

pub(crate) fn target_absent(machine: &str, message: impl Into<String>) -> ProviderError {
    ProviderRefusal::new(reason::SW_PROVIDER_TARGET_ABSENT, message)
        .action(Action::EXEC)
        .resource(machine)
        .into()
}

pub(crate) fn integrity_err(machine: &str, message: impl Into<String>) -> ProviderError {
    ProviderRefusal::new(transfer::reason::SW_TRANSFER_INTEGRITY, message)
        .action(Action::EXEC)
        .resource(machine)
        .into()
}

pub(crate) fn io_err(machine: &str, context: &str, err: Errno) -> ProviderError {
    if matches!(err, Errno::NOSPC | Errno::DQUOT) {
        return ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_NO_SPACE,
            format!("{context}: {err}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into();
    }
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("{context}: {err}"),
    }
}

pub(crate) fn std_io_err(machine: &str, context: &str, err: std::io::Error) -> ProviderError {
    if let Some(errno) = Errno::from_io_error(&err)
        && matches!(errno, Errno::NOSPC | Errno::DQUOT)
    {
        return ProviderRefusal::new(
            transfer::reason::SW_TRANSFER_NO_SPACE,
            format!("{context}: {err}"),
        )
        .action(Action::EXEC)
        .resource(machine)
        .into();
    }
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_FAILED,
        message: format!("{context}: {err}"),
    }
}

/// Validates `raw` against transfer syntax rules and enrolled-root confinement, matching
/// [`crate::fs::resolve_path_confined`]: relative paths resolve under `canonical_root`,
/// absolute paths are refused unless strictly inside `canonical_root`, and forbidden
/// sensitive subpaths (`.ssh`, `.config/somewhere`, `.local/state/somewhere`) are refused.
pub(crate) fn parse_confined_rel(
    canonical_root: &Path,
    raw: &str,
    machine: &str,
) -> Result<String, ProviderError> {
    let clean = validate_transfer_path(raw, machine)?;
    let rel = if clean.starts_with('/') {
        let abs = Path::new(&clean);
        let stripped = abs
            .strip_prefix(canonical_root)
            .map_err(|_| path_unsafe(machine, format!("{raw} is outside enrolled root")))?;
        let mut parts = Vec::new();
        for comp in stripped.components() {
            match comp {
                Component::Normal(s) => {
                    let s = s.to_str().ok_or_else(|| {
                        path_unsafe(machine, format!("{raw} contains non-UTF-8 segment"))
                    })?;
                    parts.push(s);
                }
                Component::ParentDir
                | Component::CurDir
                | Component::RootDir
                | Component::Prefix(_) => {
                    return Err(path_unsafe(
                        machine,
                        format!("{raw} contains disallowed path component"),
                    ));
                }
            }
        }
        if parts.is_empty() {
            return Err(path_unsafe(
                machine,
                format!("{raw} must name a file inside enrolled root"),
            ));
        }
        parts.join("/")
    } else {
        clean
    };
    if has_forbidden_subpath(Path::new(&rel)) {
        return Err(path_unsafe(
            machine,
            format!("{raw} targets a forbidden sensitive subpath"),
        ));
    }
    Ok(rel)
}

pub(crate) fn split_confined<'a>(
    rel: &'a str,
    machine: &str,
    raw: &str,
) -> Result<ConfinedPath<'a>, ProviderError> {
    let mut parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let leaf = parts
        .pop()
        .ok_or_else(|| path_unsafe(machine, format!("{raw} must name a file")))?;
    Ok(ConfinedPath {
        rel: rel.to_owned(),
        parents: parts,
        leaf,
    })
}

/// Computes a destination- and generation-bound hidden staging filename in the target directory.
pub(crate) fn bound_stage_name(stage_id: &str, rel_path: &str, generation: u64) -> String {
    let mut material = Vec::with_capacity(8 + 1 + rel_path.len());
    material.extend_from_slice(&generation.to_le_bytes());
    material.push(0);
    material.extend_from_slice(rel_path.as_bytes());
    let digest = sha256_hex(&material);
    format!(".sw-stage-{stage_id}-{}.tmp", &digest[..16])
}

/// Opens the enrolled directory root itself with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
/// Returns `Ok(None)` if the root directory is missing or no longer a directory.
pub(crate) fn open_root_dir(
    canonical_root: &Path,
    machine: &str,
) -> Result<Option<OwnedFd>, ProviderError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(rustix::fs::CWD, canonical_root, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
        Err(Errno::LOOP) => Err(path_unsafe(
            machine,
            format!("enrolled root {} is a symlink", canonical_root.display()),
        )),
        Err(err) => Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: format!("open enrolled root {}: {err}", canonical_root.display()),
        }),
    }
}

/// Walks parent components relative to `root_fd` using `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
/// When `create` is true, creates missing directories with mode `0o700`.
pub(crate) fn open_parent_dir(
    root_fd: &OwnedFd,
    parents: &[&str],
    create: bool,
    machine: &str,
    display_path: &str,
) -> Result<Option<OwnedFd>, ProviderError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur: Option<OwnedFd> = None;
    for seg in parents {
        let base = cur.as_ref().unwrap_or(root_fd);
        let next = match openat(base, *seg, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(Errno::NOENT) => {
                match mkdirat(base, *seg, Mode::from_raw_mode(0o700)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(err) => return Err(io_err(machine, "create parent directory", err)),
                }
                match openat(base, *seg, flags, Mode::empty()) {
                    Ok(fd) => fd,
                    Err(Errno::LOOP | Errno::NOTDIR) => {
                        return Err(path_unsafe(
                            machine,
                            format!("unsafe parent component or symlink refused ({display_path})"),
                        ));
                    }
                    Err(err) => return Err(io_err(machine, "open created parent directory", err)),
                }
            }
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(path_unsafe(
                    machine,
                    format!("unsafe parent component or symlink refused ({display_path})"),
                ));
            }
            Err(err) => return Err(io_err(machine, "traverse parent directory", err)),
        };
        cur = Some(next);
    }
    match cur {
        Some(fd) => Ok(Some(fd)),
        None => rustix::io::dup(root_fd)
            .map(Some)
            .map_err(|err| io_err(machine, "dup enrolled root fd", err)),
    }
}

/// Refuses when `leaf` already exists inside `parent_fd` as a symlink or non-regular entry.
pub(crate) fn check_destination_leaf(
    parent_fd: &OwnedFd,
    leaf: &str,
    machine: &str,
    display_path: &str,
) -> Result<(), ProviderError> {
    match statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(dst) if FileType::from_raw_mode(dst.st_mode) != FileType::RegularFile => {
            Err(path_unsafe(
                machine,
                format!("destination is a symlink or non-regular file ({display_path})"),
            ))
        }
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(io_err(machine, "stat destination", err)),
    }
}

pub(crate) fn mode_bits(raw_mode: RawMode) -> u32 {
    #[allow(
        clippy::useless_conversion,
        reason = "rustix st_mode is u16 on macOS and u32 on Linux"
    )]
    {
        u32::from(raw_mode & 0o777)
    }
}

pub(crate) fn hash_file(
    file: &mut File,
    machine: &str,
    context: &str,
) -> Result<(u64, String), ProviderError> {
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming SHA-256 over bounded buffer
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| std_io_err(machine, context, e))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok((total, hex))
}

pub(crate) async fn run_blocking<T, F>(context: &'static str, f: F) -> Result<T, ProviderError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ProviderError> + Send + 'static,
{
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn_blocking(f);
    tasks
        .join_next()
        .await
        .ok_or_else(|| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("{context} task ended without result"),
        })?
        .map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("{context} task failed: {e}"),
        })?
}

pub(crate) fn remove_stage_best_effort(parent_fd: &OwnedFd, stage_name: &str) {
    let _ = unlinkat(parent_fd, stage_name, AtFlags::empty());
}
