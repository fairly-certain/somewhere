//! Crash-durable atomic state-file writes and bounded symlink-refusing reads.
//!
//! All bundle state files (`install.json`, `manifest.json`, `schemas.json`, `.current`,
//! `.quarantine.json`, class sidecars, context-generation pins, failed-input records) route
//! through [`replace`] and [`read_bounded`], which delegate to [`sw_store::durable`] so no
//! writer skips `create_new`, `0600`, `sync_all`, or parent-directory `fsync`.

use std::io;
use std::path::Path;

/// Checks that `path` is not a symlink, returning `Ok(None)` when missing.
pub(crate) fn check_not_symlink(
    path: &Path,
    label: &str,
) -> Result<Option<std::fs::Metadata>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing symlink {label}: {}", path.display()))
        }
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("stat {label} {}: {err}", path.display())),
    }
}

fn io_error(err: sw_store::StoreError) -> io::Error {
    match err {
        sw_store::StoreError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    }
}

/// Atomically and durably replaces `path` with `bytes`:
/// refuses symlink/non-regular existing targets, creates a unique `0600` sibling temp file via
/// `create_new`, writes all bytes, `sync_all`s the file, renames it over `path`, and `fsync`s
/// the parent directory.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    sw_store::durable::replace_private(path, bytes).map_err(io_error)
}

/// Like [`replace`], staging through an explicit sibling temporary path `tmp`.
///
/// Used by lock-exclusive state-file publication so stale regular temp files from a prior crash
/// are cleaned up safely while non-regular obstacles (directories, symlinks) fail closed via
/// `create_new`.
pub(crate) fn replace_with_tmp(path: &Path, tmp: &Path, bytes: &[u8]) -> io::Result<()> {
    sw_store::durable::replace_private_with_tmp(path, tmp, bytes).map_err(io_error)
}

/// Atomically replaces `path` with `bytes` through an explicit sibling temporary path `tmp`,
/// permitting an existing symlink entry at `path` only after the caller has validated it is a
/// safe contained pointer target.
///
/// Still refuses non-regular non-symlink obstacles (such as directories) at `path`, creates
/// `tmp` exclusively with `O_CREAT|O_EXCL` (`0600`), syncs, atomically renames over `path`
/// without following any symlink at `path`, and `fsync`s the parent directory.
pub(crate) fn replace_pointer_with_tmp(path: &Path, tmp: &Path, bytes: &[u8]) -> io::Result<()> {
    sw_store::durable::replace_pointer_with_tmp(path, tmp, bytes).map_err(io_error)
}

/// Reads `path` safely with a hard upper bound of `max` bytes, returning `Ok(None)` when absent.
///
/// Refuses symlinks (via `symlink_metadata` and `O_NOFOLLOW`), non-regular files, concurrent
/// file replacement (via dev/ino re-check), and files larger than `max`.
pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    sw_store::durable::read_bounded_nofollow(path, max).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_writes_0600_leaves_no_temp_and_overwrites_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.json");
        replace(&path, b"first").expect("first replace");
        assert_eq!(
            read_bounded(&path, 64).expect("read").as_deref(),
            Some(b"first".as_slice())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        replace(&path, b"second").expect("second replace");
        assert_eq!(
            read_bounded(&path, 64).expect("read").as_deref(),
            Some(b"second".as_slice())
        );
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("state.json")]);
    }

    #[cfg(unix)]
    #[test]
    fn replace_and_read_bounded_refuse_symlinks_and_oversized_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, b"secret").expect("write outside");
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink");

        let err = replace(&link, b"overwrite").expect_err("replace must refuse symlink");
        assert!(err.to_string().contains("refusing symlink"), "{err}");
        assert_eq!(std::fs::read(&outside).expect("read"), b"secret");

        let err = read_bounded(&link, 64).expect_err("read_bounded must refuse symlink");
        assert!(err.contains("refusing symlink"), "{err}");

        let missing = dir.path().join("missing.json");
        assert_eq!(read_bounded(&missing, 64).expect("missing"), None);

        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b'x'; 129]).expect("write big");
        let err = read_bounded(&big, 128).expect_err("read_bounded must enforce bound");
        assert!(err.contains("exceeds 128 bytes"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn replace_pointer_with_tmp_replaces_symlink_entry_but_refuses_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target-dir");
        std::fs::create_dir_all(&target).expect("mkdir target");
        let ptr = dir.path().join(".current");
        let tmp = dir.path().join(".current.upgrade.tmp");
        std::os::unix::fs::symlink(&target, &ptr).expect("symlink");

        // Strict replace_with_tmp still refuses symlinks.
        let err = replace_with_tmp(&ptr, &tmp, b"next").expect_err("strict must refuse symlink");
        assert!(err.to_string().contains("refusing symlink"), "{err}");
        assert!(
            std::fs::symlink_metadata(&ptr)
                .expect("meta")
                .file_type()
                .is_symlink()
        );

        // Pointer replace atomically replaces the symlink entry without touching target.
        replace_pointer_with_tmp(&ptr, &tmp, b"next").expect("pointer replace");
        assert!(
            std::fs::symlink_metadata(&ptr)
                .expect("meta")
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read(&ptr).expect("read"), b"next");
        assert!(target.is_dir());

        // Directories at destination are still refused.
        let dir_ptr = dir.path().join(".current-dir");
        std::fs::create_dir_all(&dir_ptr).expect("mkdir dir_ptr");
        let err = replace_pointer_with_tmp(&dir_ptr, &tmp, b"next")
            .expect_err("pointer replace must refuse directory");
        assert!(err.to_string().contains("refusing non-regular"), "{err}");
    }
}
