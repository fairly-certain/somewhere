//! Atomic, crash-safe file writes built on `tempfile::NamedTempFile`, and locked `O_APPEND`
//! line appends safe under concurrent writers (including Go writers locking the same file).

use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;

use tempfile::Builder;

use crate::ToolsError;
use crate::fs::{flock_exclusive, flock_unlock, open_append_file};

/// Writes `bytes` atomically to `path`, creating missing parent directories with `dir_mode`
/// and setting the resulting file mode to `file_mode` on Unix.
pub fn write_atomic(
    path: &Path,
    bytes: &[u8],
    file_mode: u32,
    dir_mode: u32,
) -> Result<(), ToolsError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    ensure_dir(parent, dir_mode)?;

    let mut tmp = Builder::new()
        .prefix(".sw-tmp-")
        .tempfile_in(parent)
        .map_err(|e| ToolsError::io(parent, e))?;

    tmp.write_all(bytes)
        .map_err(|e| ToolsError::io(tmp.path(), e))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| ToolsError::io(tmp.path(), e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = fs::Permissions::from_mode(file_mode);
        fs::set_permissions(tmp.path(), perms).map_err(|e| ToolsError::io(tmp.path(), e))?;
    }
    #[cfg(not(unix))]
    let _ = file_mode;

    tmp.persist(path)
        .map_err(|e| ToolsError::io(path, e.error))?;
    sync_dir(parent)
}

/// Appends `bytes` to `path` under an exclusive `flock` on the target file opened with
/// `O_CREAT | O_RDWR | O_APPEND`, creating parent directories with `dir_mode` if missing.
///
/// Never replaces the inode, so concurrent Rust and Go writers locking the same log file
/// never lose records.
pub fn append_line(
    path: &Path,
    bytes: &[u8],
    file_mode: u32,
    dir_mode: u32,
) -> Result<(), ToolsError> {
    let mut file = open_append_file(path, file_mode, dir_mode)?;
    flock_exclusive(&file, false)?;
    let write_res = file
        .write_all(bytes)
        .and_then(|()| file.sync_data())
        .map_err(|e| ToolsError::io(path, e));
    let _ = flock_unlock(&file);
    write_res
}

/// Ensures `dir` exists, setting permissions on newly created leaf directories on Unix.
pub fn ensure_dir(dir: &Path, dir_mode: u32) -> Result<(), ToolsError> {
    if dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| ToolsError::io(dir, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = fs::Permissions::from_mode(dir_mode);
        fs::set_permissions(dir, perms).map_err(|e| ToolsError::io(dir, e))?;
    }
    #[cfg(not(unix))]
    let _ = dir_mode;
    Ok(())
}

/// Syncs a directory descriptor so renames and creations inside it are durable.
pub fn sync_dir(dir: &Path) -> Result<(), ToolsError> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| ToolsError::io(dir, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_creates_parents_and_replaces_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("data.txt");
        write_atomic(&path, b"first\n", 0o644, 0o755).expect("first write");
        assert_eq!(fs::read_to_string(&path).expect("read"), "first\n");

        write_atomic(&path, b"second\n", 0o600, 0o700).expect("second write");
        assert_eq!(fs::read_to_string(&path).expect("read"), "second\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn append_line_preserves_all_concurrent_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("log.jsonl");
        std::thread::scope(|s| {
            for worker in 0..8 {
                let p = path.clone();
                s.spawn(move || {
                    for i in 0..25 {
                        let line = format!("{{\"w\":{worker},\"i\":{i}}}\n");
                        append_line(&p, line.as_bytes(), 0o644, 0o755).expect("append");
                    }
                });
            }
        });
        let content = fs::read_to_string(&path).expect("read");
        assert_eq!(content.lines().count(), 200);
    }
}
