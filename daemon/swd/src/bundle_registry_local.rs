use std::io::Read as _;
use std::os::fd::BorrowedFd;
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags, fstat, open, openat};
use rustix::io::Errno;
use sw_extensions::installed::{self, INSTALL, MANIFEST, SCHEMAS};
use sw_extensions::signature::{CONFORMANCE_SIGNATURE, SIGNATURE};
use sw_extensions::upgrade::{FetchError, FetchedBundle};

use super::sha256_hex;

fn validate_local_bundle_filename(name: &str) -> Result<(), FetchError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.contains(['/', '\\', '\0'])
    {
        return Err(FetchError::FetchFailed(format!(
            "invalid bundle filename {name:?}"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => Err(FetchError::FetchFailed(format!(
            "invalid bundle filename {name:?}"
        ))),
    }
}

/// Opens `name` relative to the already-open directory descriptor `dir_fd` using
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies via `fstat` on the
/// open descriptor that it is a regular file (never blocking on FIFOs and never
/// following symlinks or resolving parent pathnames again), and reads from that exact fd.
fn read_local_bundle_bytes_at(
    dir_fd: BorrowedFd<'_>,
    dir_display: &Path,
    name: &str,
) -> Result<Option<Vec<u8>>, FetchError> {
    validate_local_bundle_filename(name)?;
    let display_path = dir_display.join(name);
    let fd = match openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(FetchError::FetchFailed(format!(
                "{}: {e}",
                display_path.display()
            )));
        }
    };
    let stat = fstat(&fd)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", display_path.display())))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(FetchError::FetchFailed(format!(
            "{}: must be a regular file, not a symlink, directory, or special file",
            display_path.display()
        )));
    }
    let mut file = std::fs::File::from(fd);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", display_path.display())))?;
    Ok(Some(bytes))
}

fn read_local_bundle_bytes_required(
    dir_fd: BorrowedFd<'_>,
    dir_display: &Path,
    name: &str,
) -> Result<Vec<u8>, FetchError> {
    read_local_bundle_bytes_at(dir_fd, dir_display, name)?.ok_or_else(|| {
        FetchError::FetchFailed(format!("{}: not found", dir_display.join(name).display()))
    })
}

fn read_local_bundle_string_opt(
    dir_fd: BorrowedFd<'_>,
    dir_display: &Path,
    name: &str,
) -> Result<Option<String>, FetchError> {
    let Some(bytes) = read_local_bundle_bytes_at(dir_fd, dir_display, name)? else {
        return Ok(None);
    };
    String::from_utf8(bytes).map(Some).map_err(|e| {
        FetchError::FetchFailed(format!(
            "{}: invalid UTF-8: {e}",
            dir_display.join(name).display()
        ))
    })
}

fn read_local_bundle_string_required(
    dir_fd: BorrowedFd<'_>,
    dir_display: &Path,
    name: &str,
) -> Result<String, FetchError> {
    read_local_bundle_string_opt(dir_fd, dir_display, name)?.ok_or_else(|| {
        FetchError::FetchFailed(format!("{}: not found", dir_display.join(name).display()))
    })
}

pub(super) fn fetch_local_dir(dir: &Path, reference: &str) -> Result<FetchedBundle, FetchError> {
    let dir_fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        FetchError::FetchFailed(format!(
            "{}: bundle source must be a real directory, not a symlink: {e}",
            dir.display()
        ))
    })?;
    let fd = std::os::fd::AsFd::as_fd(&dir_fd);
    let manifest_json = read_local_bundle_string_required(fd, dir, MANIFEST)?;
    let schemas_json = read_local_bundle_string_required(fd, dir, SCHEMAS)?;
    let mut executable_name = None;
    let mut signer = None;
    if let Some(install_str) = read_local_bundle_string_opt(fd, dir, INSTALL)? {
        let install: installed::Install = serde_json::from_str(&install_str)
            .map_err(|e| FetchError::FetchFailed(format!("install.json: {e}")))?;
        executable_name = Some(install.executable);
        signer = install.signer;
    }
    let exe_name = executable_name.ok_or_else(|| {
        FetchError::FetchFailed(format!(
            "{}: missing install.json executable",
            dir.display()
        ))
    })?;
    validate_local_bundle_filename(&exe_name)?;
    let executable_bytes = read_local_bundle_bytes_required(fd, dir, &exe_name)?;
    let executable_sha256 = sha256_hex(&executable_bytes);
    let parsed_manifest: serde_json::Value = serde_json::from_str(&manifest_json)
        .map_err(|e| FetchError::FetchFailed(format!("manifest.json: {e}")))?;
    let version = parsed_manifest["version"]
        .as_str()
        .unwrap_or("0.0.0")
        .to_owned();
    Ok(FetchedBundle {
        manifest_json,
        schemas_json,
        executable_name: exe_name,
        executable_sha256,
        executable_bytes,
        bundle_sig: read_local_bundle_string_opt(fd, dir, SIGNATURE)?,
        conformance_json: read_local_bundle_string_opt(fd, dir, sw_extensions::class::CONFORMANCE)?,
        conformance_sig: read_local_bundle_string_opt(fd, dir, CONFORMANCE_SIGNATURE)?,
        signer,
        version,
        resolved_reference: Some(reference.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn read_local_bundle_bytes_rejects_symlinks_directories_and_fifos_via_dirfd() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("secret.txt");
        std::fs::write(&outside, b"secret-data").expect("write outside");
        let bundle_dir = dir.path().join("bundle");
        std::fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
        std::fs::write(bundle_dir.join("ok.txt"), b"hello").expect("write ok");
        std::os::unix::fs::symlink(&outside, bundle_dir.join("link.txt")).expect("symlink");
        std::fs::create_dir_all(bundle_dir.join("subdir")).expect("mkdir subdir");
        let symlink_root = dir.path().join("bundle-link");
        std::os::unix::fs::symlink(&bundle_dir, &symlink_root).expect("symlink root");

        assert!(
            fetch_local_dir(&symlink_root, "file://bundle-link").is_err(),
            "O_NOFOLLOW|O_DIRECTORY must refuse symlinked bundle source directory"
        );
        let dir_fd = open(
            &bundle_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("open bundle_dir");
        let fd = std::os::fd::AsFd::as_fd(&dir_fd);
        assert_eq!(
            read_local_bundle_bytes_required(fd, &bundle_dir, "ok.txt").expect("regular file"),
            b"hello"
        );
        assert!(
            read_local_bundle_bytes_required(fd, &bundle_dir, "link.txt").is_err(),
            "openat O_NOFOLLOW must refuse symlink"
        );
        assert!(
            read_local_bundle_bytes_required(fd, &bundle_dir, "subdir").is_err(),
            "fstat RegularFile check must refuse directory"
        );
        assert!(
            read_local_bundle_bytes_required(fd, &bundle_dir, "../secret.txt").is_err(),
            "path traversal filename must be refused"
        );
        // Non-blocking FIFO check: creating a named pipe must fail fast instead of blocking.
        let fifo_path = bundle_dir.join("pipe.txt");
        rustix::fs::mknodat(fd, "pipe.txt", FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)
            .expect("create fifo");
        assert!(fifo_path.exists());
        assert!(
            read_local_bundle_bytes_required(fd, &bundle_dir, "pipe.txt").is_err(),
            "O_NONBLOCK + fstat RegularFile must reject FIFO without blocking"
        );
    }
}
