//! Bounded, symlink-refusing regular-file readers and writers built on `rustix`.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;

/// Reads a regular file up to `max_bytes` without following symlinks at `path` or blocking on
/// FIFOs/devices, returning `InvalidData` if the file is larger than `max_bytes`.
/// Returns `Ok(None)` when `path` does not exist.
pub fn read_regular_nofollow(path: &Path, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    read_regular_inner(path, max_bytes, false, false)
}

/// Reads at most the first `max_bytes` of a regular file without following symlinks at `path`
/// or blocking on FIFOs/devices (matching bounded `head -c` reads).
/// Returns `Ok(None)` when `path` does not exist.
pub fn read_regular_prefix_nofollow(path: &Path, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    read_regular_inner(path, max_bytes, false, true)
}

/// Reads a private regular file up to `max_bytes` without following symlinks at `path` or
/// blocking on FIFOs/devices. On Unix, refuses files readable/writable/executable by group or
/// others (`mode & 0o077 != 0`) or owned by a UID other than the current effective UID.
/// Returns `Ok(None)` when `path` does not exist.
pub fn read_regular_private_nofollow(path: &Path, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    read_regular_inner(path, max_bytes, true, false)
}

/// Opens a regular file for writing without following symlinks at `path`, applying `mode` when
/// creating on Unix.
pub fn open_private_write_nofollow(
    path: &Path,
    mode: u32,
    create: bool,
    append: bool,
    truncate: bool,
) -> io::Result<File> {
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags, fstat, open};

        let mut flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if create {
            flags |= OFlags::CREATE;
        }
        if append {
            flags |= OFlags::APPEND;
        }
        if truncate {
            flags |= OFlags::TRUNC;
        }
        #[allow(
            clippy::useless_conversion,
            reason = "rustix::fs::RawMode is u16 on macOS and u32 on Linux"
        )]
        let raw_mode = mode.try_into().unwrap_or(0);
        let fd = open(path, flags, Mode::from_bits_truncate(raw_mode)).map_err(io::Error::from)?;
        let stat = fstat(&fd).map_err(io::Error::from)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{}: not a regular file", path.display()),
            ));
        }
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::OpenOptions::new()
            .write(true)
            .create(create)
            .append(append)
            .truncate(truncate)
            .open(path)
    }
}

fn read_regular_inner(
    path: &Path,
    max_bytes: usize,
    private: bool,
    truncate: bool,
) -> io::Result<Option<Vec<u8>>> {
    let pre_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if pre_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: refuses symlink", path.display()),
        ));
    }
    if !pre_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: not a regular file", path.display()),
        ));
    }
    if !truncate && pre_meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: exceeds {max_bytes} bytes", path.display()),
        ));
    }

    #[cfg(unix)]
    let (file, fmeta) = {
        use rustix::fs::{FileType, Mode, OFlags, fstat, open};
        use std::os::unix::fs::MetadataExt as _;

        let fd = match open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(err) => return Err(io::Error::from(err)),
        };
        let stat = fstat(&fd).map_err(io::Error::from)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{}: not a regular file", path.display()),
            ));
        }
        let file = File::from(fd);
        let fmeta = file.metadata()?;
        if !fmeta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{}: not a regular file", path.display()),
            ));
        }
        if pre_meta.dev() != fmeta.dev() || pre_meta.ino() != fmeta.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{}: file changed during open", path.display()),
            ));
        }
        if private {
            use std::os::unix::fs::PermissionsExt as _;
            let mode_bits = fmeta.permissions().mode();
            if (mode_bits & 0o077) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{}: private file must not be accessible to group or others (mode {:04o})",
                        path.display(),
                        mode_bits & 0o777
                    ),
                ));
            }
            let euid = rustix::process::geteuid().as_raw();
            if fmeta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{}: private file owner uid {} does not match current euid {euid}",
                        path.display(),
                        fmeta.uid()
                    ),
                ));
            }
        }
        (file, fmeta)
    };
    #[cfg(not(unix))]
    let (file, fmeta) = {
        let _ = private;
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let fmeta = file.metadata()?;
        if !fmeta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{}: not a regular file", path.display()),
            ));
        }
        (file, fmeta)
    };

    if !truncate && fmeta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: exceeds {max_bytes} bytes", path.display()),
        ));
    }
    let mut bytes = Vec::new();
    let limit = if truncate {
        max_bytes as u64
    } else {
        max_bytes as u64 + 1
    };
    file.take(limit).read_to_end(&mut bytes)?;
    if !truncate && bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: exceeds {max_bytes} bytes", path.display()),
        ));
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn reads_missing_and_regular_and_rejects_oversized() {
        let dir = std::env::temp_dir().join(format!("sw-nofollow-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.txt");
        assert_eq!(read_regular_nofollow(&missing, 64).unwrap(), None);

        let file = dir.join("data.txt");
        std::fs::write(&file, b"hello").unwrap();
        assert_eq!(
            read_regular_nofollow(&file, 64).unwrap(),
            Some(b"hello".to_vec())
        );
        assert!(read_regular_nofollow(&file, 4).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(read_regular_nofollow(&link, 64).is_err());

            let priv_file = dir.join("priv.json");
            let mut out =
                open_private_write_nofollow(&priv_file, 0o600, true, false, true).unwrap();
            out.write_all(b"{}").unwrap();
            drop(out);
            std::fs::set_permissions(&priv_file, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                read_regular_private_nofollow(&priv_file, 64).unwrap(),
                Some(b"{}".to_vec())
            );
            std::fs::set_permissions(&priv_file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_regular_private_nofollow(&priv_file, 64).is_err());
            assert!(open_private_write_nofollow(&link, 0o600, true, false, true).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
