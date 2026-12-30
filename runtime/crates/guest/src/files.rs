//! Safe guest file/tree validation, bounded `.tar.gz` packing, and atomic verified
//! unpacking for `sw-machined`.
//!
//! Mirrors the path-safety and integrity invariants of `runtime/internal/guestfiles/`.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tar::{Builder as TarBuilder, EntryType, Header};
use tempfile::Builder as TempBuilder;

use crate::control::{hex_lower, is_lower_sha256_hex};
use crate::files_archive::{
    copy_hashed_exact, has_special_mode, open_regular_nofollow, read_sorted_dir_names,
    refuse_non_regular_target, sync_dir, validate_relative_symlink_within_root,
};
use crate::{GuestError, GuestResult};

/// Maximum number of entries allowed in a packed or unpacked directory tree.
pub const MAX_TREE_ENTRIES: usize = 10_000;
/// Maximum UTF-8 byte length for a relative tree entry path.
pub const MAX_TREE_PATH_LEN: usize = 4096;
/// Maximum directory nesting depth for a relative tree entry path.
pub const MAX_TREE_DEPTH: usize = 64;
/// Maximum wire header JSON line length (including trailing `\n`).
pub const MAX_PULL_HEADER_BYTES: usize = 4096;

const DEFAULT_MAX_FILE_BYTES: u64 = 256 << 20;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 512 << 20;

/// Metadata binding one file or archive payload's length, SHA-256, and permission bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadata {
    pub size: u64,
    pub sha256: String,
    pub mode: u32,
}

/// How [`pack_tree_tar_gz`] treats symbolic links encountered inside the source root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymlinkPolicy {
    /// Reject any symlink encountered in the tree (matches Go `guestfiles/push_tree.go`).
    #[default]
    Reject,
    /// Skip symlinks silently when packing.
    Skip,
    /// Preserve relative symlinks strictly confined within the tree root.
    PreserveRelativeWithinRoot,
}

/// Bounded limits enforced while packing or unpacking files and directory trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub symlink_policy: SymlinkPolicy,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_TREE_ENTRIES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            symlink_policy: SymlinkPolicy::Reject,
        }
    }
}

/// In-memory packed `.tar.gz` archive paired with its exact size and SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedArchive {
    pub bytes: Vec<u8>,
    pub metadata: FileMetadata,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
}

/// Summary returned after atomically publishing an unpacked `.tar.gz` directory tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackedTree {
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub archive_size: u64,
    pub archive_sha256: String,
}

/// Validates file metadata: lowercase 64-char hex SHA-256 and ordinary permission bits only.
pub fn validate_file_metadata(meta: &FileMetadata) -> GuestResult<()> {
    if !is_lower_sha256_hex(&meta.sha256) || (meta.mode & !0o777) != 0 {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_METADATA",
            "invalid file size, SHA-256, or permission bits",
        ));
    }
    Ok(())
}

/// Encodes a [`FileMetadata`] wire header line (`JSON + "\n"`), bounded to 4096 bytes.
pub fn encode_wire_header(meta: &FileMetadata) -> GuestResult<Vec<u8>> {
    validate_file_metadata(meta)?;
    let mut line = serde_json::to_vec(meta)?;
    line.push(b'\n');
    if line.len() > MAX_PULL_HEADER_BYTES {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_HEADER",
            "file transfer header exceeds maximum length",
        ));
    }
    Ok(line)
}

/// Decodes and validates a [`FileMetadata`] wire header line (with or without trailing `\n`).
pub fn decode_wire_header(line: &[u8]) -> GuestResult<FileMetadata> {
    if line.len() > MAX_PULL_HEADER_BYTES {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_HEADER",
            "file transfer header exceeds maximum length",
        ));
    }
    let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
    let meta: FileMetadata = serde_json::from_slice(trimmed).map_err(|err| {
        GuestError::invalid(
            "SW_GUEST_FILE_HEADER",
            format!("invalid transfer header: {err}"),
        )
    })?;
    validate_file_metadata(&meta)?;
    Ok(meta)
}

/// Validates a clean absolute guest path with no `..`, `.`, NUL, control chars, or trailing slash.
pub fn validate_guest_abs_path(path: &str) -> GuestResult<()> {
    if path.is_empty()
        || path.len() > MAX_TREE_PATH_LEN
        || !path.starts_with('/')
        || path.contains('\0')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(GuestError::invalid(
            "SW_GUEST_PATH_INVALID",
            format!("guest path must be a clean absolute path: {path:?}"),
        ));
    }
    if path != "/" && path.ends_with('/') {
        return Err(GuestError::invalid(
            "SW_GUEST_PATH_INVALID",
            format!("guest path must not end with '/': {path:?}"),
        ));
    }
    if path.contains("//") {
        return Err(GuestError::invalid(
            "SW_GUEST_PATH_INVALID",
            format!("guest path must not contain empty segments: {path:?}"),
        ));
    }
    for seg in path.split('/').skip(1) {
        if path != "/" && (seg.is_empty() || seg == "." || seg == "..") {
            return Err(GuestError::invalid(
                "SW_GUEST_PATH_INVALID",
                format!("guest path contains forbidden segment: {path:?}"),
            ));
        }
    }
    Ok(())
}

/// Validates a relative archive/tree entry path: non-empty, relative, no `..`/`.`/control/NUL,
/// bounded length (`<= 4096`), and bounded depth (`< 64`).
pub fn validate_tree_rel_path(name: &str) -> GuestResult<()> {
    if name.is_empty()
        || name == "."
        || name.len() > MAX_TREE_PATH_LEN
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains('\0')
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_PATH_INVALID",
            format!("invalid relative tree path: {name:?}"),
        ));
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() >= MAX_TREE_DEPTH {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_PATH_DEPTH",
            format!("tree path exceeds depth limit: {name:?}"),
        ));
    }
    for part in parts {
        if part.is_empty() || part == "." || part == ".." {
            return Err(GuestError::invalid(
                "SW_GUEST_TREE_PATH_INVALID",
                format!("tree path contains forbidden segment: {name:?}"),
            ));
        }
    }
    Ok(())
}

/// Rejects ambiguous local destinations (`.`, `..`, `/`, or `..` traversal for directories).
pub fn validate_local_destination(local: &str, directory: bool) -> GuestResult<()> {
    if local.trim().is_empty()
        || local.contains('\0')
        || local.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(GuestError::invalid(
            "SW_GUEST_LOCAL_PATH_INVALID",
            "local destination path must be non-empty and free of control characters",
        ));
    }
    let trimmed = local.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(GuestError::invalid(
            "SW_GUEST_LOCAL_PATH_INVALID",
            "local destination must name an entry, not filesystem root",
        ));
    }
    let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    let Some(&last) = parts.last() else {
        return Err(GuestError::invalid(
            "SW_GUEST_LOCAL_PATH_INVALID",
            "local destination must name an entry",
        ));
    };
    if last == "." || last == ".." {
        return Err(GuestError::invalid(
            "SW_GUEST_LOCAL_PATH_INVALID",
            "local destination must not end in '.' or '..'",
        ));
    }
    if directory && parts.contains(&"..") {
        return Err(GuestError::invalid(
            "SW_GUEST_LOCAL_PATH_INVALID",
            "local directory destination must not contain '..' segments",
        ));
    }
    Ok(())
}

/// Packs one regular local file (refusing symlinks and special mode bits) into a `.tar.gz`.
pub fn pack_file_tar_gz(
    path: &Path,
    entry_name: &str,
    limits: &ArchiveLimits,
) -> GuestResult<PackedArchive> {
    validate_tree_rel_path(entry_name)?;
    let file = open_regular_nofollow(path)?;
    let meta = file
        .metadata()
        .map_err(|err| GuestError::io(format!("stat {}", path.display()), err))?;
    let mode = meta.permissions().mode();
    if !meta.is_file() || has_special_mode(mode) {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_TYPE",
            "file upload source must be a regular file with ordinary permissions",
        ));
    }
    if meta.len() > limits.max_file_bytes || meta.len() > limits.max_total_bytes {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_SIZE",
            "file exceeds archive size limit",
        ));
    }

    let mut compressed = Vec::new();
    {
        let encoder = GzEncoder::new(&mut compressed, Compression::default());
        let mut tar = TarBuilder::new(encoder);
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(meta.len());
        header.set_mode(mode & 0o777);
        header.set_mtime(0);
        header.set_cksum();
        tar.append_data(&mut header, entry_name, file.take(meta.len()))
            .map_err(|err| GuestError::io("write tar entry", err))?;
        let encoder = tar
            .into_inner()
            .map_err(|err| GuestError::io("finish tar stream", err))?;
        let _ = encoder
            .finish()
            .map_err(|err| GuestError::io("finish gzip stream", err))?;
    }
    let digest = hex_lower(&Sha256::digest(&compressed));
    Ok(PackedArchive {
        metadata: FileMetadata {
            size: compressed.len() as u64,
            sha256: digest,
            mode: mode & 0o777,
        },
        bytes: compressed,
        entry_count: 1,
        total_uncompressed_bytes: meta.len(),
    })
}

/// Packs a directory tree into a deterministic `.tar.gz` under strict entry and size limits.
pub fn pack_tree_tar_gz(root_dir: &Path, limits: &ArchiveLimits) -> GuestResult<PackedArchive> {
    let root_meta = fs::symlink_metadata(root_dir)
        .map_err(|err| GuestError::io(format!("lstat {}", root_dir.display()), err))?;
    let root_mode = root_meta.permissions().mode();
    if !root_meta.is_dir() || has_special_mode(root_mode) {
        return Err(GuestError::invalid(
            "SW_GUEST_TREE_SOURCE",
            "directory upload source must be a real directory with ordinary permissions",
        ));
    }

    let mut compressed = Vec::new();
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    {
        let encoder = GzEncoder::new(&mut compressed, Compression::default());
        let mut tar = TarBuilder::new(encoder);
        let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.to_path_buf(), String::new())];
        while let Some((abs_dir, rel_dir)) = stack.pop() {
            let mut names =
                read_sorted_dir_names(&abs_dir, limits.max_entries.saturating_sub(entry_count))?;
            let mut subdirs = Vec::new();
            for name in names.drain(..) {
                let rel = if rel_dir.is_empty() {
                    name.clone()
                } else {
                    format!("{rel_dir}/{name}")
                };
                validate_tree_rel_path(&rel)?;
                if entry_count >= limits.max_entries {
                    return Err(GuestError::invalid(
                        "SW_GUEST_TREE_LIMIT",
                        "directory source exceeds entry limit",
                    ));
                }
                let abs = abs_dir.join(&name);
                let meta = fs::symlink_metadata(&abs)
                    .map_err(|err| GuestError::io(format!("lstat {rel}"), err))?;
                let ft = meta.file_type();
                let mode = meta.permissions().mode();
                if ft.is_symlink() {
                    handle_pack_symlink(
                        &abs,
                        &rel,
                        limits.symlink_policy,
                        &mut tar,
                        &mut entry_count,
                    )?;
                    continue;
                }
                if has_special_mode(mode) || (!ft.is_dir() && !ft.is_file()) {
                    return Err(GuestError::invalid(
                        "SW_GUEST_TREE_ENTRY",
                        format!("directory upload refuses non-regular or special entry: {rel}"),
                    ));
                }
                entry_count += 1;
                if ft.is_dir() {
                    let mut header = Header::new_gnu();
                    header.set_entry_type(EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(mode & 0o777);
                    header.set_mtime(0);
                    header.set_cksum();
                    tar.append_data(&mut header, &rel, io::empty())
                        .map_err(|err| GuestError::io(format!("pack dir {rel}"), err))?;
                    subdirs.push((abs, rel));
                } else {
                    let file_len = meta.len();
                    if file_len > limits.max_file_bytes
                        || total_bytes.saturating_add(file_len) > limits.max_total_bytes
                    {
                        return Err(GuestError::invalid(
                            "SW_GUEST_TREE_SIZE",
                            format!("directory source exceeds size limit at {rel}"),
                        ));
                    }
                    let file = open_regular_nofollow(&abs)?;
                    let mut header = Header::new_gnu();
                    header.set_entry_type(EntryType::Regular);
                    header.set_size(file_len);
                    header.set_mode(mode & 0o777);
                    header.set_mtime(0);
                    header.set_cksum();
                    tar.append_data(&mut header, &rel, file.take(file_len))
                        .map_err(|err| GuestError::io(format!("pack file {rel}"), err))?;
                    total_bytes = total_bytes.saturating_add(file_len);
                }
            }
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
            }
        }
        let encoder = tar
            .into_inner()
            .map_err(|err| GuestError::io("finish tar stream", err))?;
        let _ = encoder
            .finish()
            .map_err(|err| GuestError::io("finish gzip stream", err))?;
    }

    let digest = hex_lower(&Sha256::digest(&compressed));
    Ok(PackedArchive {
        metadata: FileMetadata {
            size: compressed.len() as u64,
            sha256: digest,
            mode: root_mode & 0o777,
        },
        bytes: compressed,
        entry_count,
        total_uncompressed_bytes: total_bytes,
    })
}

fn handle_pack_symlink<W: Write>(
    abs: &Path,
    rel: &str,
    policy: SymlinkPolicy,
    tar: &mut TarBuilder<W>,
    entry_count: &mut usize,
) -> GuestResult<()> {
    match policy {
        SymlinkPolicy::Reject => Err(GuestError::invalid(
            "SW_GUEST_TREE_SYMLINK",
            format!("directory upload refuses symlink entry: {rel}"),
        )),
        SymlinkPolicy::Skip => Ok(()),
        SymlinkPolicy::PreserveRelativeWithinRoot => {
            let link_target =
                fs::read_link(abs).map_err(|err| GuestError::io(format!("readlink {rel}"), err))?;
            validate_relative_symlink_within_root(rel, &link_target)?;
            *entry_count += 1;
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_mtime(0);
            header.set_cksum();
            tar.append_link(&mut header, rel, link_target)
                .map_err(|err| GuestError::io(format!("pack symlink {rel}"), err))?;
            Ok(())
        }
    }
}

/// Atomically writes one verified file to `target` using sibling `tempfile` staging,
/// rejecting symlink/non-regular destinations and verifying exact byte length, EOF, and SHA-256.
pub fn unpack_file<R: Read>(target: &Path, mut reader: R, meta: &FileMetadata) -> GuestResult<()> {
    validate_file_metadata(meta)?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            GuestError::invalid(
                "SW_GUEST_LOCAL_PATH_INVALID",
                "file target requires a parent directory",
            )
        })?;
    sw_machined_core::fs::ensure_dir(parent, 0o755)?;
    refuse_non_regular_target(target)?;

    let mut staged = TempBuilder::new()
        .prefix(".sw-upload-")
        .tempfile_in(parent)
        .map_err(|err| GuestError::io("create temp staging file", err))?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let copied = copy_hashed_exact(&mut reader, &mut staged, &mut hasher, meta.size)?;
    if copied != meta.size {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_TRUNCATED",
            "file stream ended before declared length",
        ));
    }
    let mut extra = [0u8; 1];
    if reader
        .read(&mut extra)
        .map_err(|err| GuestError::io("check trailing file bytes", err))?
        != 0
    {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_EXTRA",
            "file input did not end at declared length",
        ));
    }
    let actual_sha = hex_lower(&hasher.finalize());
    if actual_sha != meta.sha256 {
        return Err(GuestError::invalid(
            "SW_GUEST_FILE_SHA256_MISMATCH",
            "received file SHA-256 differs from declared digest",
        ));
    }
    fs::set_permissions(staged.path(), fs::Permissions::from_mode(meta.mode))
        .map_err(|err| GuestError::io("chmod staged file", err))?;
    staged
        .as_file()
        .sync_all()
        .map_err(|err| GuestError::io("fsync staged file", err))?;
    refuse_non_regular_target(target)?;
    staged
        .persist(target)
        .map_err(|err| GuestError::io("publish staged file", err.error))?;
    sync_dir(parent);
    Ok(())
}
