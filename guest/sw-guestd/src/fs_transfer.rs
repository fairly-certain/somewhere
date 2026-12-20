//! Protocol v2 binary file transfer handlers (`transfer.*`) in the workspace worker.
//!
//! Every operation walks components strictly without following symlinks (`O_NOFOLLOW`), refuses
//! special files (symlinks, FIFOs, devices, sockets, set-id files), stages writes to a private
//! `0600` sibling file bound to both `stage_id` and the destination path hash, and commits with
//! full SHA-256 verification, `fsync`, atomic `renameat`, and parent directory `fsync`.

use crate::fsys::{self, Stat};
use crate::path_guard::{self, Root, io_problem, problem};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use sw_guest_protocol::b64;
use sw_guest_protocol::sha256::{self, Sha256};
use sw_guest_protocol::wire::{
    MAX_GUEST_TRANSFER_CHUNK, Problem, TransferAbortReq, TransferAbortResp, TransferCommitReq,
    TransferCommitResp, TransferReadBinMeta, TransferReadReq, TransferReadResp,
    TransferStageWriteReq, TransferStageWriteResp, TransferStatReq, TransferStatResp,
};

const IO_BUF_BYTES: usize = 64 * 1024;

pub(crate) fn hex_digest(raw: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in raw {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 15) as usize] as char);
    }
    out
}

pub(crate) fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn sync_dir(dir: &OwnedFd, path: &str) -> Result<(), Problem> {
    let cloned = dir.try_clone().map_err(|e| io_problem(&e, path))?;
    File::from(cloned)
        .sync_all()
        .map_err(|e| io_problem(&e, path))
}

/// Validates a relative file path for transfer/CAS: no leading/trailing `/`, no `..`, no NUL,
/// and no reserved internal staging filenames.
pub(crate) fn split_transfer_path(path: &str) -> Result<Vec<String>, Problem> {
    path_guard::file_path(path)?;
    let parts = path_guard::split(path)?;
    if parts.is_empty() {
        return Err(problem("invalid_path", "file path may not be empty"));
    }
    for part in &parts {
        if part.starts_with(".sw-gt-") || part.starts_with(".sw-cas-") {
            return Err(problem(
                "invalid_path",
                format!("{path}: reserved transfer staging name"),
            ));
        }
    }
    Ok(parts)
}

/// Walks parent components from `root` strictly without following any symbolic link.
/// When `create_missing` is true, missing parent directories are created (`0755`) and opened with
/// `O_NOFOLLOW | O_DIRECTORY`.
pub(crate) fn open_parent_nofollow(
    root: &Root,
    parts: &[String],
    path: &str,
    create_missing: bool,
) -> Result<(OwnedFd, String), Problem> {
    open_parent_nofollow_track(root, parts, path, create_missing, None)
}

/// Like [`open_parent_nofollow`], notifying `on_created` immediately for each ancestor directory
/// whose child was newly created so callers can enforce bounded FD caps and propagate errors.
pub(crate) fn open_parent_nofollow_track(
    root: &Root,
    parts: &[String],
    path: &str,
    create_missing: bool,
    mut on_created: Option<&mut dyn FnMut(String, OwnedFd) -> Result<(), Problem>>,
) -> Result<(OwnedFd, String), Problem> {
    let Some((file_name, parents)) = parts.split_last() else {
        return Err(problem("invalid_path", "file path may not be empty"));
    };
    let mut current = root.fd().try_clone().map_err(|e| io_problem(&e, path))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    for (idx, part) in parents.iter().enumerate() {
        if create_missing {
            match fsys::mkdirat(&current, part, 0o755) {
                Ok(()) => {
                    if let Some(cb) = on_created.as_deref_mut() {
                        let parent_dup = current.try_clone().map_err(|e| io_problem(&e, path))?;
                        let label = if idx == 0 {
                            ".".to_owned()
                        } else {
                            parents[..idx].join("/")
                        };
                        cb(label, parent_dup)?;
                    }
                }
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => return Err(io_problem(&e, path)),
            }
        }
        current = match fsys::openat(&current, part, flags, 0) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(problem(
                    "escape_refused",
                    format!("{path}: symbolic link ancestor is refused"),
                ));
            }
            Err(e)
                if e.raw_os_error() == Some(libc::ENOTDIR)
                    && fsys::lstat_at(&current, part).is_ok_and(|st| st.is_symlink()) =>
            {
                return Err(problem(
                    "escape_refused",
                    format!("{path}: symbolic link ancestor is refused"),
                ));
            }
            Err(e) => return Err(io_problem(&e, path)),
        };
    }
    Ok((current, file_name.clone()))
}

fn validate_stage_id(stage_id: &str) -> Result<(), Problem> {
    if stage_id.is_empty()
        || stage_id.len() > 64
        || !stage_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(problem(
            "invalid_params",
            "stage_id must be 1..=64 ASCII alphanumeric, `_`, or `-` characters",
        ));
    }
    Ok(())
}

fn stage_filename(stage_id: &str, canonical_path: &str) -> String {
    let path_hash = hex_digest(&sha256::digest(canonical_path.as_bytes()));
    format!(".sw-gt-{stage_id}-{}.tmp", &path_hash[..12])
}

pub(crate) fn hash_file(file: &mut File, path: &str) -> Result<(u64, String), Problem> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| io_problem(&e, path))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| io_problem(&e, path))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex_digest(&hasher.finish())))
}

fn check_regular_stat(stat: &Stat, path: &str) -> Result<(), Problem> {
    if stat.is_dir() {
        return Err(problem("is_directory", format!("{path} is a directory")));
    }
    if !stat.is_file() {
        return Err(problem(
            "not_regular",
            format!("{path} is a {}, not a regular file", stat.kind()),
        ));
    }
    if stat.permissions() & 0o6000 != 0 {
        return Err(problem(
            "unsafe_mode",
            format!("{path} has set-id bits set"),
        ));
    }
    Ok(())
}

pub(crate) fn stat(home: &str, req: &TransferStatReq) -> Result<TransferStatResp, Problem> {
    let root = path_guard::open_root(home, &req.root)?;
    let parts = split_transfer_path(&req.path)?;
    let (parent, name) = match open_parent_nofollow(&root, &parts, &req.path, false) {
        Ok(found) => found,
        Err(err) if err.code == "not_found" => {
            return Ok(TransferStatResp {
                exists: false,
                kind: None,
                size: 0,
                sha256: None,
                mode: None,
            });
        }
        Err(err) => return Err(err),
    };
    let stat = match fsys::lstat_at(&parent, &name) {
        Ok(stat) => stat,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            return Ok(TransferStatResp {
                exists: false,
                kind: None,
                size: 0,
                sha256: None,
                mode: None,
            });
        }
        Err(e) => return Err(io_problem(&e, &req.path)),
    };
    if !stat.is_file() {
        let kind = match stat.kind() {
            "file" => "regular",
            other => other,
        };
        return Ok(TransferStatResp {
            exists: true,
            kind: Some(kind.to_owned()),
            size: stat.size,
            sha256: None,
            mode: Some(stat.permissions()),
        });
    }
    if stat.permissions() & 0o6000 != 0 {
        return Err(problem(
            "unsafe_mode",
            format!("{} has set-id bits set", req.path),
        ));
    }
    let (fd, opened_stat) =
        match fsys::open_regular(&parent, &name).map_err(|e| io_problem(&e, &req.path))? {
            Ok(pair) => pair,
            Err(changed) => {
                return Err(problem(
                    "not_regular",
                    format!("{} changed into a {}", req.path, changed.kind()),
                ));
            }
        };
    let mut file = File::from(fd);
    let (size, sha) = hash_file(&mut file, &req.path)?;
    Ok(TransferStatResp {
        exists: true,
        kind: Some("regular".to_owned()),
        size,
        sha256: Some(sha),
        mode: Some(opened_stat.permissions() & 0o777),
    })
}

pub(crate) fn read(home: &str, req: &TransferReadReq) -> Result<TransferReadResp, Problem> {
    let (meta, data) = read_bytes(home, req)?;
    Ok(TransferReadResp {
        data_b64: b64::encode(&data),
        offset: meta.offset,
        total_size: meta.total_size,
        eof: meta.eof,
        chunk_sha256: meta.chunk_sha256,
    })
}

pub(crate) fn read_bytes(
    home: &str,
    req: &TransferReadReq,
) -> Result<(TransferReadBinMeta, Vec<u8>), Problem> {
    if req.length == 0 || req.length as usize > MAX_GUEST_TRANSFER_CHUNK {
        return Err(problem(
            "invalid_params",
            format!("length must be between 1 and {MAX_GUEST_TRANSFER_CHUNK}"),
        ));
    }
    let root = path_guard::open_root(home, &req.root)?;
    let parts = split_transfer_path(&req.path)?;
    let (parent, name) = open_parent_nofollow(&root, &parts, &req.path, false)?;
    let (fd, stat) =
        match fsys::open_regular(&parent, &name).map_err(|e| io_problem(&e, &req.path))? {
            Ok(pair) => pair,
            Err(non_reg) => {
                check_regular_stat(&non_reg, &req.path)?;
                return Err(problem(
                    "not_regular",
                    format!("{} is not regular", req.path),
                ));
            }
        };
    check_regular_stat(&stat, &req.path)?;
    if req.offset > stat.size {
        return Err(problem(
            "invalid_params",
            format!("offset {} exceeds file size {}", req.offset, stat.size),
        ));
    }
    let mut file = File::from(fd);
    file.seek(SeekFrom::Start(req.offset))
        .map_err(|e| io_problem(&e, &req.path))?;
    let to_read = (req.length).min(stat.size.saturating_sub(req.offset)) as usize;
    let mut data = vec![0u8; to_read];
    let mut read_total = 0usize;
    while read_total < to_read {
        let n = file
            .read(&mut data[read_total..])
            .map_err(|e| io_problem(&e, &req.path))?;
        if n == 0 {
            break;
        }
        read_total += n;
    }
    data.truncate(read_total);
    let end = req.offset.saturating_add(read_total as u64);
    let chunk_sha256 = hex_digest(&sha256::digest(&data));
    Ok((
        TransferReadBinMeta {
            offset: req.offset,
            total_size: stat.size,
            eof: end >= stat.size,
            chunk_sha256,
        },
        data,
    ))
}

pub(crate) fn stage_write(
    home: &str,
    req: &TransferStageWriteReq,
) -> Result<TransferStageWriteResp, Problem> {
    let data = b64::decode(&req.data_b64)
        .ok_or_else(|| problem("invalid_params", "data_b64 is not valid base64"))?;
    stage_write_bytes(home, &req.root, &req.path, &req.stage_id, req.offset, &data)
}

pub(crate) fn stage_write_bytes(
    home: &str,
    root: &str,
    path: &str,
    stage_id: &str,
    offset: u64,
    data: &[u8],
) -> Result<TransferStageWriteResp, Problem> {
    validate_stage_id(stage_id)?;
    if data.len() > MAX_GUEST_TRANSFER_CHUNK {
        return Err(problem(
            "chunk_too_large",
            format!(
                "chunk size {} exceeds {MAX_GUEST_TRANSFER_CHUNK}",
                data.len()
            ),
        ));
    }
    let root = path_guard::open_root(home, root)?;
    let parts = split_transfer_path(path)?;
    let canonical_path = parts.join("/");
    let (parent, _target_name) = open_parent_nofollow(&root, &parts, path, true)?;
    let stage_name = stage_filename(stage_id, &canonical_path);

    let mut file = if offset == 0 {
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
        let fd = fsys::openat(&parent, &stage_name, flags, 0o600).map_err(|e| {
            if e.raw_os_error() == Some(libc::EEXIST) {
                problem("stage_exists", "staging file already exists for offset 0")
            } else {
                io_problem(&e, path)
            }
        })?;
        File::from(fd)
    } else {
        let (fd, stat) =
            match fsys::open_regular_rw(&parent, &stage_name).map_err(|e| io_problem(&e, path))? {
                Ok(pair) => pair,
                Err(non_reg) => {
                    return Err(problem(
                        "not_regular",
                        format!("staging entry is a {}", non_reg.kind()),
                    ));
                }
            };
        if stat.size != offset {
            return Err(problem(
                "offset_mismatch",
                format!(
                    "expected stage offset {}, actual stage size is {}",
                    offset, stat.size
                ),
            ));
        }
        let mut file = File::from(fd);
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| io_problem(&e, path))?;
        file
    };

    if !data.is_empty() {
        file.write_all(data).map_err(|e| io_problem(&e, path))?;
    }

    Ok(TransferStageWriteResp {
        bytes_written: data.len() as u64,
        chunk_sha256: hex_digest(&sha256::digest(data)),
    })
}

pub(crate) fn commit(home: &str, req: &TransferCommitReq) -> Result<TransferCommitResp, Problem> {
    validate_stage_id(&req.stage_id)?;
    if !is_hex64(&req.expected_sha256) {
        return Err(problem(
            "invalid_params",
            "expected_sha256 must be 64 lowercase hex characters",
        ));
    }
    if req.mode & 0o6000 != 0 {
        return Err(problem(
            "unsafe_mode",
            "setuid and setgid bits are refused on transfer commit",
        ));
    }
    let final_mode = match req.mode & 0o777 {
        0 => 0o644,
        m => m,
    };
    let root = path_guard::open_root(home, &req.root)?;
    let parts = split_transfer_path(&req.path)?;
    let canonical_path = parts.join("/");
    let (parent, target_name) = open_parent_nofollow(&root, &parts, &req.path, false)?;
    let stage_name = stage_filename(&req.stage_id, &canonical_path);

    let (fd, _stat) =
        match fsys::open_regular_rw(&parent, &stage_name).map_err(|e| io_problem(&e, &req.path))? {
            Ok(pair) => pair,
            Err(non_reg) => {
                return Err(problem(
                    "not_regular",
                    format!("staging entry is a {}", non_reg.kind()),
                ));
            }
        };
    let mut file = File::from(fd);
    let (actual_size, actual_sha256) = hash_file(&mut file, &req.path)?;
    if actual_size != req.expected_size {
        let _ = fsys::unlinkat(&parent, &stage_name);
        return Err(problem(
            "size_mismatch",
            format!(
                "staged size {actual_size} does not match expected {}",
                req.expected_size
            ),
        ));
    }
    if actual_sha256 != req.expected_sha256 {
        let _ = fsys::unlinkat(&parent, &stage_name);
        return Err(problem(
            "digest_mismatch",
            "staged file sha256 does not match expected_sha256",
        ));
    }

    match fsys::lstat_at(&parent, &target_name) {
        Ok(existing) => {
            if existing.is_dir() {
                let _ = fsys::unlinkat(&parent, &stage_name);
                return Err(problem(
                    "is_directory",
                    format!("{} is a directory", req.path),
                ));
            }
            if !existing.is_file() {
                let _ = fsys::unlinkat(&parent, &stage_name);
                return Err(problem(
                    "not_regular",
                    format!(
                        "{} is a {}, refusing to overwrite non-regular file",
                        req.path,
                        existing.kind()
                    ),
                ));
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
        Err(e) => {
            let _ = fsys::unlinkat(&parent, &stage_name);
            return Err(io_problem(&e, &req.path));
        }
    }

    file.set_permissions(std::fs::Permissions::from_mode(final_mode))
        .map_err(|e| io_problem(&e, &req.path))?;
    file.sync_all().map_err(|e| io_problem(&e, &req.path))?;
    drop(file);

    fsys::renameat(&parent, &stage_name, &target_name).map_err(|e| {
        let _ = fsys::unlinkat(&parent, &stage_name);
        io_problem(&e, &req.path)
    })?;
    sync_dir(&parent, &req.path)?;

    Ok(TransferCommitResp {
        size: actual_size,
        sha256: actual_sha256,
        mode: final_mode,
    })
}

pub(crate) fn abort(home: &str, req: &TransferAbortReq) -> Result<TransferAbortResp, Problem> {
    validate_stage_id(&req.stage_id)?;
    let root = path_guard::open_root(home, &req.root)?;
    let parts = split_transfer_path(&req.path)?;
    let canonical_path = parts.join("/");
    let (parent, _target_name) = match open_parent_nofollow(&root, &parts, &req.path, false) {
        Ok(found) => found,
        Err(err) if err.code == "not_found" => return Ok(TransferAbortResp { removed: false }),
        Err(err) => return Err(err),
    };
    let stage_name = stage_filename(&req.stage_id, &canonical_path);
    match fsys::lstat_at(&parent, &stage_name) {
        Ok(stat) if stat.is_file() => {
            fsys::unlinkat(&parent, &stage_name).map_err(|e| io_problem(&e, &req.path))?;
            Ok(TransferAbortResp { removed: true })
        }
        Ok(other) => Err(problem(
            "not_regular",
            format!("staging entry is a {}", other.kind()),
        )),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            Ok(TransferAbortResp { removed: false })
        }
        Err(e) => Err(io_problem(&e, &req.path)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    fn temp_home(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sw-guestd-transfer-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn round_trips_zero_byte_and_binary_staged_transfer() {
        let base = temp_home("roundtrip");
        let home = base.to_str().unwrap();

        // 0-byte file
        let empty_sha = hex_digest(&sha256::digest(b""));
        stage_write(
            home,
            &TransferStageWriteReq {
                root: String::new(),
                path: "empty.bin".into(),
                stage_id: "st_empty".into(),
                offset: 0,
                data_b64: b64::encode(b""),
            },
        )
        .unwrap();
        let committed = commit(
            home,
            &TransferCommitReq {
                root: String::new(),
                path: "empty.bin".into(),
                stage_id: "st_empty".into(),
                expected_size: 0,
                expected_sha256: empty_sha.clone(),
                mode: 0o640,
            },
        )
        .unwrap();
        assert_eq!(committed.size, 0);
        assert_eq!(committed.sha256, empty_sha);
        assert_eq!(committed.mode, 0o640);

        // Multi-chunk binary file with all byte values
        let payload: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
        let full_sha = hex_digest(&sha256::digest(&payload));
        let w1 = stage_write(
            home,
            &TransferStageWriteReq {
                root: String::new(),
                path: "nested/dir/data.bin".into(),
                stage_id: "st_bin".into(),
                offset: 0,
                data_b64: b64::encode(&payload[..2048]),
            },
        )
        .unwrap();
        assert_eq!(w1.bytes_written, 2048);

        // Wrong offset is rejected
        let bad_off = stage_write(
            home,
            &TransferStageWriteReq {
                root: String::new(),
                path: "nested/dir/data.bin".into(),
                stage_id: "st_bin".into(),
                offset: 1024,
                data_b64: b64::encode(&payload[2048..]),
            },
        )
        .unwrap_err();
        assert_eq!(bad_off.code, "offset_mismatch");

        let w2 = stage_write(
            home,
            &TransferStageWriteReq {
                root: String::new(),
                path: "nested/dir/data.bin".into(),
                stage_id: "st_bin".into(),
                offset: 2048,
                data_b64: b64::encode(&payload[2048..]),
            },
        )
        .unwrap();
        assert_eq!(w2.bytes_written, (payload.len() - 2048) as u64);

        let committed = commit(
            home,
            &TransferCommitReq {
                root: String::new(),
                path: "nested/dir/data.bin".into(),
                stage_id: "st_bin".into(),
                expected_size: payload.len() as u64,
                expected_sha256: full_sha.clone(),
                mode: 0o600,
            },
        )
        .unwrap();
        assert_eq!(committed.sha256, full_sha);
        assert_eq!(committed.mode, 0o600);

        let st = stat(
            home,
            &TransferStatReq {
                root: String::new(),
                path: "nested/dir/data.bin".into(),
            },
        )
        .unwrap();
        assert!(st.exists);
        assert_eq!(st.kind.as_deref(), Some("regular"));
        assert_eq!(st.size, payload.len() as u64);
        assert_eq!(st.sha256.as_deref(), Some(full_sha.as_str()));
        assert_eq!(st.mode, Some(0o600));

        // Read back in two ranges
        let r1 = read(
            home,
            &TransferReadReq {
                root: String::new(),
                path: "nested/dir/data.bin".into(),
                offset: 0,
                length: 3000,
            },
        )
        .unwrap();
        assert!(!r1.eof);
        let r2 = read(
            home,
            &TransferReadReq {
                root: String::new(),
                path: "nested/dir/data.bin".into(),
                offset: 3000,
                length: 3000,
            },
        )
        .unwrap();
        assert!(r2.eof);
        let mut combined = b64::decode(&r1.data_b64).unwrap();
        combined.extend_from_slice(&b64::decode(&r2.data_b64).unwrap());
        assert_eq!(combined, payload);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn refuses_symlink_escape_fifo_setid_and_digest_mismatch() {
        let base = temp_home("refusals");
        let home = base.to_str().unwrap();
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("sub/real.txt"), b"ok").unwrap();
        symlink("real.txt", base.join("sub/link.txt")).unwrap();
        symlink("/etc", base.join("etc_link")).unwrap();
        let fifo = base.join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );

        // Symlink ancestor is refused
        let err = read(
            home,
            &TransferReadReq {
                root: String::new(),
                path: "etc_link/passwd".into(),
                offset: 0,
                length: 64,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, "escape_refused");

        // Final symlink and FIFO refused on read
        assert_eq!(
            read(
                home,
                &TransferReadReq {
                    root: String::new(),
                    path: "sub/link.txt".into(),
                    offset: 0,
                    length: 64,
                },
            )
            .unwrap_err()
            .code,
            "not_regular"
        );
        assert_eq!(
            read(
                home,
                &TransferReadReq {
                    root: String::new(),
                    path: "pipe".into(),
                    offset: 0,
                    length: 64,
                },
            )
            .unwrap_err()
            .code,
            "not_regular"
        );

        // Digest mismatch cleans up stage file
        stage_write(
            home,
            &TransferStageWriteReq {
                root: String::new(),
                path: "bad.bin".into(),
                stage_id: "st_bad".into(),
                offset: 0,
                data_b64: b64::encode(b"hello"),
            },
        )
        .unwrap();
        let mismatch = commit(
            home,
            &TransferCommitReq {
                root: String::new(),
                path: "bad.bin".into(),
                stage_id: "st_bad".into(),
                expected_size: 5,
                expected_sha256: "0".repeat(64),
                mode: 0o644,
            },
        )
        .unwrap_err();
        assert_eq!(mismatch.code, "digest_mismatch");
        assert!(!base.join("bad.bin").exists());

        // Set-id bit refused
        stage_write(
            home,
            &TransferStageWriteReq {
                root: String::new(),
                path: "setid.bin".into(),
                stage_id: "st_suid".into(),
                offset: 0,
                data_b64: b64::encode(b"x"),
            },
        )
        .unwrap();
        let setid_err = commit(
            home,
            &TransferCommitReq {
                root: String::new(),
                path: "setid.bin".into(),
                stage_id: "st_suid".into(),
                expected_size: 1,
                expected_sha256: hex_digest(&sha256::digest(b"x")),
                mode: 0o4755,
            },
        )
        .unwrap_err();
        assert_eq!(setid_err.code, "unsafe_mode");
        let aborted = abort(
            home,
            &TransferAbortReq {
                root: String::new(),
                path: "setid.bin".into(),
                stage_id: "st_suid".into(),
            },
        )
        .unwrap();
        assert!(aborted.removed);
        assert!(
            !abort(
                home,
                &TransferAbortReq {
                    root: String::new(),
                    path: "setid.bin".into(),
                    stage_id: "st_suid".into(),
                },
            )
            .unwrap()
            .removed
        );

        // Stage bound to path A cannot commit to path B
        stage_write(
            home,
            &TransferStageWriteReq {
                root: String::new(),
                path: "a.bin".into(),
                stage_id: "st_bound".into(),
                offset: 0,
                data_b64: b64::encode(b"abc"),
            },
        )
        .unwrap();
        let cross = commit(
            home,
            &TransferCommitReq {
                root: String::new(),
                path: "b.bin".into(),
                stage_id: "st_bound".into(),
                expected_size: 3,
                expected_sha256: hex_digest(&sha256::digest(b"abc")),
                mode: 0o644,
            },
        )
        .unwrap_err();
        assert_eq!(cross.code, "not_found");

        let _ = std::fs::remove_dir_all(&base);
    }
}
