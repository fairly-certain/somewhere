//! Wire-level guest file and directory transfer helpers matching Go's `guestfiles`
//! (`receive.go`, `send.go`, `push.go`, `pull.go`).
//!
//! Used by both `sw-machined internal receive|send` and host-side
//! `push-file | pull-file | push-directory | pull-directory`.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use rustix::fs::{Mode, OFlags, openat};
use sha2::{Digest as _, Sha256};
use tempfile::Builder as TempBuilder;

use crate::control::{ExecRequest, GuestClient, hex_lower};
use crate::files::{
    ArchiveLimits, FileMetadata, MAX_PULL_HEADER_BYTES, decode_wire_header, encode_wire_header,
    pack_file_tar_gz, pack_tree_tar_gz, unpack_file, validate_file_metadata,
    validate_guest_abs_path, validate_local_destination,
};
use crate::files_archive::{
    copy_hashed_exact, has_special_mode, open_regular_nofollow, publish_directory_atomic, sync_dir,
    unpack_tar_into_stage,
};
use crate::{GuestError, GuestResult};

/// Receives one regular file beneath `home` after verifying exact byte length, EOF,
/// and SHA-256, refusing symlink components in the destination path.
pub fn receive_file<R: Read>(
    home: &Path,
    target: &Path,
    meta: &FileMetadata,
    input: R,
) -> GuestResult<()> {
    validate_file_metadata(meta)?;
    let _ = resolve_beneath_home(home, target, true)?;
    unpack_file(target, input, meta)
}

/// Reads one regular file beneath `home` (no symlinks, no special bits) and writes
/// the JSON wire header line followed by the exact file bytes to `output`.
pub fn send_file<W: Write>(home: &Path, target: &Path, mut output: W) -> GuestResult<FileMetadata> {
    let _ = resolve_beneath_home(home, target, false)?;
    let mut file = open_regular_nofollow(target)?;
    let meta_fs = file
        .metadata()
        .map_err(|err| GuestError::io("stat download source", err))?;
    let mode = meta_fs.permissions().mode();
    if !meta_fs.is_file() || has_special_mode(mode) {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_TYPE",
            "file download source must be a regular file with ordinary permissions",
        ));
    }
    let mut data = Vec::with_capacity(meta_fs.len() as usize);
    file.read_to_end(&mut data)
        .map_err(|err| GuestError::io("read download source", err))?;
    if data.len() as u64 != meta_fs.len() {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_CHANGED",
            "download source changed while reading",
        ));
    }
    let meta = FileMetadata {
        size: data.len() as u64,
        sha256: hex_lower(&Sha256::digest(&data)),
        mode: mode & 0o777,
    };
    let header = encode_wire_header(&meta)?;
    output
        .write_all(&header)
        .and_then(|()| output.write_all(&data))
        .and_then(|()| output.flush())
        .map_err(|err| GuestError::io("stream download source", err))?;
    Ok(meta)
}

/// Receives a `.tar.gz` directory archive beneath `home`, verifies exact length and SHA-256,
/// unpacks into private sibling staging, and atomically publishes `target`.
pub fn receive_tree<R: Read>(
    home: &Path,
    target: &Path,
    meta: &FileMetadata,
    input: R,
    limits: &ArchiveLimits,
) -> GuestResult<()> {
    validate_file_metadata(meta)?;
    let _ = resolve_beneath_home(home, target, true)?;
    let parent = target.parent().ok_or_else(|| {
        GuestError::invalid("SW_GUEST_TREE_DEST", "tree destination requires parent dir")
    })?;
    let name = target.file_name().ok_or_else(|| {
        GuestError::invalid("SW_GUEST_TREE_DEST", "tree destination requires leaf name")
    })?;

    let mut reader = input;
    let mut archive_bytes = Vec::new();
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let copied = copy_hashed_exact(&mut reader, &mut archive_bytes, &mut hasher, meta.size)?;
    if copied != meta.size {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_TRUNCATED",
            "directory archive ended before declared length",
        ));
    }
    let mut extra = [0u8; 1];
    if reader
        .read(&mut extra)
        .map_err(|err| GuestError::io("check trailing tree bytes", err))?
        != 0
    {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_EXTRA",
            "directory archive did not end at declared length",
        ));
    }
    if hex_lower(&hasher.finalize()) != meta.sha256 {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_SHA256_MISMATCH",
            "directory archive SHA-256 differs from declared digest",
        ));
    }

    let stage = TempBuilder::new()
        .prefix(".sw-tree-")
        .tempdir_in(parent)
        .map_err(|err| GuestError::io("create tree staging dir", err))?;
    let gz = GzDecoder::new(archive_bytes.as_slice());
    let _ = unpack_tar_into_stage(stage.path(), gz, limits)?;
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(meta.mode))
        .map_err(|err| GuestError::io("chmod tree root", err))?;
    publish_directory_atomic(parent, stage.path(), name)?;
    let old = stage.keep();
    if old.exists() {
        let _ = fs::remove_dir_all(&old);
    }
    sync_dir(parent);
    Ok(())
}

/// Snapshots a real directory beneath `home` as `.tar.gz` and streams the JSON wire
/// header followed by the exact archive bytes to `output`.
pub fn send_tree<W: Write>(
    home: &Path,
    target: &Path,
    mut output: W,
    limits: &ArchiveLimits,
) -> GuestResult<FileMetadata> {
    let _ = resolve_beneath_home(home, target, false)?;
    let packed = pack_tree_tar_gz(target, limits)?;
    let header = encode_wire_header(&packed.metadata)?;
    output
        .write_all(&header)
        .and_then(|()| output.write_all(&packed.bytes))
        .and_then(|()| output.flush())
        .map_err(|err| GuestError::io("stream directory archive", err))?;
    Ok(packed.metadata)
}

/// Host helper: hashes one regular local file and pushes it over `stream` using
/// `internal receive-file`.
pub fn push_file(
    stream: UnixStream,
    local: &Path,
    remote_target: &str,
    mode: u32,
    expected_boot_id: &str,
    timeout: Duration,
) -> GuestResult<FileMetadata> {
    validate_guest_abs_path(remote_target)?;
    if (mode & !0o777) != 0 {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_MODE",
            "mode must contain ordinary permission bits only",
        ));
    }
    let mut file = open_regular_nofollow(local)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|err| GuestError::io("read upload source", err))?;
    let meta = FileMetadata {
        size: data.len() as u64,
        sha256: hex_lower(&Sha256::digest(&data)),
        mode,
    };
    push_bytes(
        stream,
        data,
        remote_target,
        &meta,
        "receive-file",
        expected_boot_id,
        timeout,
    )?;
    Ok(meta)
}

/// Host helper: packs a local directory as `.tar.gz` and pushes it over `stream` using
/// `internal receive-directory`.
pub fn push_directory(
    stream: UnixStream,
    local: &Path,
    remote_target: &str,
    limits: &ArchiveLimits,
    expected_boot_id: &str,
    timeout: Duration,
) -> GuestResult<FileMetadata> {
    validate_guest_abs_path(remote_target)?;
    let packed = pack_tree_tar_gz(local, limits)?;
    push_bytes(
        stream,
        packed.bytes,
        remote_target,
        &packed.metadata,
        "receive-directory",
        expected_boot_id,
        timeout,
    )?;
    Ok(packed.metadata)
}

/// Host helper: pulls one regular file from the guest via `internal send-file` and
/// atomically publishes it at `local` after SHA-256 verification.
pub fn pull_file(
    stream: UnixStream,
    remote_source: &str,
    local: &Path,
    expected_boot_id: &str,
    timeout: Duration,
) -> GuestResult<FileMetadata> {
    validate_guest_abs_path(remote_source)?;
    validate_local_destination(&local.to_string_lossy(), false)?;
    let (meta, body) = pull_bytes(
        stream,
        remote_source,
        "send-file",
        expected_boot_id,
        timeout,
    )?;
    unpack_file(local, body.as_slice(), &meta)?;
    Ok(meta)
}

/// Host helper: pulls a `.tar.gz` directory tree via `internal send-directory` and
/// atomically publishes it at `local` after SHA-256 and entry verification.
pub fn pull_directory(
    stream: UnixStream,
    remote_source: &str,
    local: &Path,
    limits: &ArchiveLimits,
    expected_boot_id: &str,
    timeout: Duration,
) -> GuestResult<FileMetadata> {
    validate_guest_abs_path(remote_source)?;
    validate_local_destination(&local.to_string_lossy(), true)?;
    let (meta, body) = pull_bytes(
        stream,
        remote_source,
        "send-directory",
        expected_boot_id,
        timeout,
    )?;
    let _ = crate::files_archive::unpack_tree_tar_gz(
        local,
        body.as_slice(),
        &meta.sha256,
        meta.size,
        limits,
    )?;
    Ok(meta)
}

/// Convenience helper for single-file `.tar.gz` push using [`pack_file_tar_gz`].
pub fn push_file_tar_gz(
    stream: UnixStream,
    local: &Path,
    entry_name: &str,
    remote_target: &str,
    limits: &ArchiveLimits,
    expected_boot_id: &str,
    timeout: Duration,
) -> GuestResult<FileMetadata> {
    validate_guest_abs_path(remote_target)?;
    let packed = pack_file_tar_gz(local, entry_name, limits)?;
    push_bytes(
        stream,
        packed.bytes,
        remote_target,
        &packed.metadata,
        "receive-file",
        expected_boot_id,
        timeout,
    )?;
    Ok(packed.metadata)
}

fn push_bytes(
    stream: UnixStream,
    bytes: Vec<u8>,
    target: &str,
    meta: &FileMetadata,
    receiver: &str,
    expected_boot_id: &str,
    timeout: Duration,
) -> GuestResult<()> {
    let req = ExecRequest {
        expected_boot_id: expected_boot_id.to_owned(),
        argv: vec![
            "/usr/local/bin/somewhere".to_owned(),
            "internal".to_owned(),
            receiver.to_owned(),
            target.to_owned(),
            "--size".to_owned(),
            meta.size.to_string(),
            "--sha256".to_owned(),
            meta.sha256.clone(),
            "--mode".to_owned(),
            format!("{:o}", meta.mode),
        ],
        stdin: Some(bytes),
        output_cap: 4096,
        ..ExecRequest::default()
    };
    let mut client = GuestClient::new(stream, timeout);
    let res = client.execute(req)?;
    if res.exit_code != 0 {
        return Err(GuestError::Control(format!(
            "guest receiver exited with code {}",
            res.exit_code
        )));
    }
    Ok(())
}

fn pull_bytes(
    stream: UnixStream,
    remote: &str,
    sender: &str,
    expected_boot_id: &str,
    timeout: Duration,
) -> GuestResult<(FileMetadata, Vec<u8>)> {
    let req = ExecRequest {
        expected_boot_id: expected_boot_id.to_owned(),
        argv: vec![
            "/usr/local/bin/somewhere".to_owned(),
            "internal".to_owned(),
            sender.to_owned(),
            remote.to_owned(),
        ],
        output_cap: 64 << 20,
        ..ExecRequest::default()
    };
    let mut client = GuestClient::new(stream, timeout);
    let res = client.execute(req)?;
    if res.exit_code != 0 {
        let detail = String::from_utf8_lossy(&res.stderr);
        return Err(GuestError::Control(format!(
            "guest sender exited with code {}: {}",
            res.exit_code,
            detail.trim()
        )));
    }
    let Some(nl) = res.stdout.iter().position(|&b| b == b'\n') else {
        return Err(GuestError::Protocol(
            "guest sender ended without a file header".to_owned(),
        ));
    };
    if nl + 1 > MAX_PULL_HEADER_BYTES {
        return Err(GuestError::Protocol(
            "guest sender header exceeded maximum length".to_owned(),
        ));
    }
    let meta = decode_wire_header(&res.stdout[..nl])?;
    let body = res.stdout[nl + 1..].to_vec();
    if body.len() as u64 != meta.size {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_SIZE_MISMATCH",
            "pulled payload length differs from declared size",
        ));
    }
    if hex_lower(&Sha256::digest(&body)) != meta.sha256 {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_SHA256_MISMATCH",
            "pulled payload SHA-256 differs from declared digest",
        ));
    }
    Ok((meta, body))
}

fn resolve_beneath_home(home: &Path, target: &Path, create_parents: bool) -> GuestResult<PathBuf> {
    let home_str = home.to_string_lossy();
    let target_str = target.to_string_lossy();
    validate_guest_abs_path(&home_str)?;
    validate_guest_abs_path(&target_str)?;
    let rel = target.strip_prefix(home).map_err(|_| {
        GuestError::invalid(
            "SW_GUEST_PATH_ESCAPE",
            "file path must be strictly beneath the guest home directory",
        )
    })?;
    if rel.as_os_str().is_empty() {
        return Err(GuestError::invalid(
            "SW_GUEST_PATH_ESCAPE",
            "file path must name an entry beneath home",
        ));
    }
    let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
    let mut cur_fd = openat(
        rustix::fs::CWD,
        home,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| GuestError::io("open guest home", err.into()))?;

    for comp in parent_rel.components() {
        let name = comp.as_os_str();
        let next = match openat(
            &cur_fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) if create_parents => {
                rustix::fs::mkdirat(&cur_fd, name, Mode::from_raw_mode(0o700))
                    .map_err(|err| GuestError::io("mkdir parent beneath home", err.into()))?;
                let _ = rustix::fs::fsync(&cur_fd);
                openat(
                    &cur_fd,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| GuestError::io("open created parent beneath home", err.into()))?
            }
            Err(err) => {
                return Err(GuestError::invalid(
                    "SW_GUEST_SYMLINK_PARENT",
                    format!("destination parent must be a real directory: {err}"),
                ));
            }
        };
        cur_fd = next;
    }
    let _ = cur_fd;
    Ok(rel.to_path_buf())
}
