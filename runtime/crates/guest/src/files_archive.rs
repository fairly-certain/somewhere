//! Atomic `.tar.gz` directory unpacking, symlink confinement, and `NOFOLLOW`
//! filesystem helpers for `sw-machined-guest`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use rustix::fs::{Mode, OFlags, openat};
use sha2::{Digest as _, Sha256};
use tar::{Archive, EntryType};
use tempfile::Builder as TempBuilder;

use crate::control::{hex_lower, is_lower_sha256_hex};
use crate::files::{ArchiveLimits, SymlinkPolicy, UnpackedTree, validate_tree_rel_path};
use crate::{GuestError, GuestResult};

/// Verifies a `.tar.gz` stream's exact byte size & SHA-256, unpacks it into private
/// sibling staging under strict entry/path/symlink checks, and atomically publishes `dest_dir`.
pub fn unpack_tree_tar_gz<R: Read>(
    dest_dir: &Path,
    mut reader: R,
    expected_sha256: &str,
    expected_size: u64,
    limits: &ArchiveLimits,
) -> GuestResult<UnpackedTree> {
    if !is_lower_sha256_hex(expected_sha256) {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_SHA256",
            "expected archive SHA-256 must be 64 lowercase hex digits",
        ));
    }
    let parent = dest_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            GuestError::invalid(
                "SW_GUEST_LOCAL_PATH_INVALID",
                "tree destination requires a parent dir",
            )
        })?;
    sw_machined_core::fs::ensure_dir(parent, 0o755)?;
    let name = dest_dir.file_name().ok_or_else(|| {
        GuestError::invalid(
            "SW_GUEST_LOCAL_PATH_INVALID",
            "tree destination requires a leaf name",
        )
    })?;

    let mut archive_buf = Vec::new();
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let copied = copy_hashed_exact(&mut reader, &mut archive_buf, &mut hasher, expected_size)?;
    if copied != expected_size {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_TRUNCATED",
            "tree archive ended before declared length",
        ));
    }
    let mut extra = [0u8; 1];
    if reader
        .read(&mut extra)
        .map_err(|err| GuestError::io("check trailing archive bytes", err))?
        != 0
    {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_EXTRA",
            "tree archive did not end at declared length",
        ));
    }
    let actual_sha = hex_lower(&hasher.finalize());
    if actual_sha != expected_sha256 {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_SHA256_MISMATCH",
            "tree archive SHA-256 differs from declared digest",
        ));
    }

    let stage_dir = TempBuilder::new()
        .prefix(".sw-tree-")
        .tempdir_in(parent)
        .map_err(|err| GuestError::io("create staging directory", err))?;
    let gz = GzDecoder::new(archive_buf.as_slice());
    let (entry_count, total_uncompressed_bytes) =
        unpack_tar_into_stage(stage_dir.path(), gz, limits)?;

    if let Ok(meta) = fs::symlink_metadata(dest_dir)
        && !meta.is_dir()
    {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_DEST",
            "directory destination exists and is not a real directory",
        ));
    }
    publish_directory_atomic(parent, stage_dir.path(), name)?;
    // Once exchanged/moved, prevent TempDir drop from removing the newly published directory.
    let old_path = stage_dir.keep();
    if old_path.exists() {
        let _ = fs::remove_dir_all(&old_path);
    }
    sync_dir(parent);
    Ok(UnpackedTree {
        entry_count,
        total_uncompressed_bytes,
        archive_size: expected_size,
        archive_sha256: actual_sha,
    })
}

pub(crate) fn unpack_tar_into_stage<R: Read>(
    stage: &Path,
    reader: R,
    limits: &ArchiveLimits,
) -> GuestResult<(usize, u64)> {
    let mut archive = Archive::new(reader);
    let mut seen: BTreeMap<String, EntryType> = BTreeMap::new();
    let mut dirs: Vec<(PathBuf, u32)> = Vec::new();
    let mut total_bytes = 0u64;

    let entries = archive
        .entries()
        .map_err(|err| GuestError::io("read tar entries", err))?;
    for entry_res in entries {
        if seen.len() >= limits.max_entries {
            return Err(GuestError::invalid(
                "SW_GUEST_TREE_LIMIT",
                "archive exceeds maximum entry count",
            ));
        }
        let mut entry = entry_res.map_err(|err| GuestError::io("read tar entry", err))?;
        let raw_path = entry
            .path()
            .map_err(|err| GuestError::io("decode tar entry path", err))?
            .to_string_lossy()
            .into_owned();
        let kind = entry.header().entry_type();
        let clean = if kind == EntryType::Directory {
            raw_path.strip_suffix('/').unwrap_or(&raw_path).to_owned()
        } else {
            raw_path
        };
        validate_tree_rel_path(&clean)?;
        let mode = entry
            .header()
            .mode()
            .map_err(|err| GuestError::io("read tar entry mode", err))?;
        if (mode & !0o777) != 0 {
            return Err(GuestError::invalid(
                "SW_GUEST_TREE_MODE",
                format!("archive entry has forbidden mode bits: {clean}"),
            ));
        }
        if seen.contains_key(&clean) {
            return Err(GuestError::invalid(
                "SW_GUEST_TREE_DUP",
                format!("archive contains duplicate path: {clean}"),
            ));
        }
        if let Some((parent_rel, _)) = clean.rsplit_once('/')
            && seen.get(parent_rel) != Some(&EntryType::Directory)
        {
            return Err(GuestError::invalid(
                "SW_GUEST_TREE_ORDER",
                format!("archive must list real parent directory before {clean}"),
            ));
        }
        let target = stage.join(&clean);
        match kind {
            EntryType::Directory => {
                if entry.size() != 0 {
                    return Err(GuestError::invalid(
                        "SW_GUEST_TREE_ENTRY",
                        format!("directory entry must have zero size: {clean}"),
                    ));
                }
                fs::create_dir(&target)
                    .map_err(|err| GuestError::io(format!("mkdir {clean}"), err))?;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o700))
                    .map_err(|err| GuestError::io(format!("chmod {clean}"), err))?;
                dirs.push((target, mode & 0o777));
            }
            EntryType::Regular => {
                let size = entry.size();
                if size > limits.max_file_bytes
                    || total_bytes.saturating_add(size) > limits.max_total_bytes
                {
                    return Err(GuestError::invalid(
                        "SW_GUEST_TREE_SIZE",
                        format!("archive exceeds size limit at {clean}"),
                    ));
                }
                let mut file = create_exclusive_file(&target, 0o600)?;
                let mut bounded = (&mut entry).take(size);
                let n = io::copy(&mut bounded, &mut file)
                    .map_err(|err| GuestError::io(format!("extract {clean}"), err))?;
                if n != size {
                    return Err(GuestError::invalid(
                        "SW_GUEST_TREE_TRUNCATED",
                        format!("truncated tar entry: {clean}"),
                    ));
                }
                fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o777))
                    .map_err(|err| GuestError::io(format!("chmod {clean}"), err))?;
                file.sync_all()
                    .map_err(|err| GuestError::io(format!("fsync {clean}"), err))?;
                total_bytes = total_bytes.saturating_add(size);
            }
            EntryType::Symlink => {
                if limits.symlink_policy != SymlinkPolicy::PreserveRelativeWithinRoot {
                    return Err(GuestError::invalid(
                        "SW_GUEST_TREE_SYMLINK",
                        format!("archive refuses symlink entry: {clean}"),
                    ));
                }
                let link_name = entry
                    .link_name()
                    .map_err(|err| GuestError::io("read symlink target", err))?
                    .ok_or_else(|| {
                        GuestError::invalid("SW_GUEST_TREE_SYMLINK", "symlink missing target")
                    })?;
                validate_relative_symlink_within_root(&clean, &link_name)?;
                std::os::unix::fs::symlink(link_name, &target)
                    .map_err(|err| GuestError::io(format!("create symlink {clean}"), err))?;
            }
            _ => {
                return Err(GuestError::invalid(
                    "SW_GUEST_TREE_ENTRY",
                    format!("archive refuses unsupported entry type: {clean}"),
                ));
            }
        }
        seen.insert(clean, kind);
    }

    for (dir, mode) in dirs.into_iter().rev() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode))
            .map_err(|err| GuestError::io("chmod unpacked dir", err))?;
        sync_dir(&dir);
    }
    Ok((seen.len(), total_bytes))
}

pub(crate) fn validate_relative_symlink_within_root(
    entry_rel: &str,
    target: &Path,
) -> GuestResult<()> {
    if target.as_os_str().is_empty() || target.is_absolute() {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_SYMLINK_ESCAPE",
            format!("symlink {entry_rel} must be relative"),
        ));
    }
    let mut depth: isize = entry_rel
        .rsplit_once('/')
        .map_or(0, |(parent, _)| parent.split('/').count() as isize);
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(GuestError::invalid(
                        "SW_GUEST_TREE_SYMLINK_ESCAPE",
                        format!("symlink {entry_rel} escapes archive root"),
                    ));
                }
            }
            Component::Normal(_) => depth += 1,
            Component::RootDir | Component::Prefix(_) => {
                return Err(GuestError::invalid(
                    "SW_GUEST_TREE_SYMLINK_ESCAPE",
                    format!("symlink {entry_rel} must be relative"),
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn open_regular_nofollow(path: &Path) -> GuestResult<File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = openat(rustix::fs::CWD, path, flags, Mode::empty())
        .map_err(|err| GuestError::io(format!("open {}", path.display()), err.into()))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|err| GuestError::io(format!("stat {}", path.display()), err))?;
    if !meta.is_file() {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_TYPE",
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

pub(crate) fn create_exclusive_file(path: &Path, mode: u32) -> GuestResult<File> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(rustix::fs::CWD, path, flags, Mode::from_raw_mode(mode as _))
        .map_err(|err| GuestError::io(format!("create {}", path.display()), err.into()))?;
    Ok(File::from(fd))
}

pub(crate) fn refuse_non_regular_target(target: &Path) -> GuestResult<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(GuestError::invalid(
            "SW_GUEST_FILE_TYPE",
            format!("{} exists and is not a regular file", target.display()),
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(GuestError::io(format!("lstat {}", target.display()), err)),
    }
}

pub(crate) fn publish_directory_atomic(
    parent: &Path,
    stage_path: &Path,
    name: &std::ffi::OsStr,
) -> GuestResult<()> {
    let stage_name = stage_path.file_name().ok_or_else(|| {
        GuestError::invalid("SW_GUEST_TREE_STAGE", "staging directory missing leaf name")
    })?;
    let dest = parent.join(name);
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{RenameFlags, renameat_with};
        let dir_fd = openat(
            rustix::fs::CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| GuestError::io("open parent dir", err.into()))?;
        let flags = if dest.exists() || fs::symlink_metadata(&dest).is_ok() {
            RenameFlags::EXCHANGE
        } else {
            RenameFlags::NOREPLACE
        };
        renameat_with(&dir_fd, stage_name, &dir_fd, name, flags)
            .map_err(|err| GuestError::io("atomic publish directory", err.into()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stage_name;
        if fs::symlink_metadata(&dest).is_ok() {
            let backup = parent.join(format!(
                ".sw-tree-old-{}",
                sw_machined_core::fs::random_hex_id()
            ));
            sw_machined_core::fs::rename_atomic(&dest, &backup)?;
            if let Err(err) = sw_machined_core::fs::rename_atomic(stage_path, &dest) {
                let _ = sw_machined_core::fs::rename_atomic(&backup, &dest);
                return Err(err.into());
            }
            let _ = fs::remove_dir_all(&backup);
            Ok(())
        } else {
            sw_machined_core::fs::rename_atomic(stage_path, &dest)?;
            Ok(())
        }
    }
}

pub(crate) fn has_special_mode(mode: u32) -> bool {
    (mode & 0o7000) != 0
}

pub(crate) fn sync_dir(dir: &Path) {
    if let Ok(fd) = openat(
        rustix::fs::CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        let _ = rustix::fs::fsync(&fd);
    }
}

pub(crate) fn copy_hashed_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    hasher: &mut Sha256,
    expected: u64,
) -> GuestResult<u64> {
    let mut buf = vec![0u8; 32 << 10];
    let mut remaining = expected;
    let mut total = 0u64;
    while remaining > 0 {
        let max_read = (remaining as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..max_read])
            .map_err(|err| GuestError::io("read transfer stream", err))?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .map_err(|err| GuestError::io("write staged data", err))?;
        hasher.update(&buf[..n]);
        remaining -= n as u64;
        total += n as u64;
    }
    Ok(total)
}

pub(crate) fn read_sorted_dir_names(dir: &Path, max_allowed: usize) -> GuestResult<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| GuestError::io("readdir", err))? {
        if names.len() >= max_allowed {
            return Err(GuestError::invalid(
                "SW_GUEST_TREE_LIMIT",
                "directory source exceeds entry limit",
            ));
        }
        let entry = entry.map_err(|err| GuestError::io("readdir entry", err))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        names.push(name);
    }
    names.sort();
    Ok(names)
}
