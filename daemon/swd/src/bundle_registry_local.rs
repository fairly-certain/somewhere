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

fn fetch_local_dir_fd(
    dir_fd: rustix::fd::OwnedFd,
    dir: &Path,
    reference: &str,
) -> Result<FetchedBundle, FetchError> {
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

/// Opens `dir` without following a symlink at its final path component, even when `dir` ends
/// with trailing slashes (e.g. `file:///tmp/link/`), by stripping trailing slashes via
/// `Path::components` and opening the normalized path directly with
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (preserving compatibility with
/// searchable-only `0o111` parent directories).
fn open_dir_nofollow(dir: &Path, label: &str) -> Result<rustix::fd::OwnedFd, FetchError> {
    let normalized: std::path::PathBuf = dir.components().collect();
    open(
        &normalized,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        FetchError::FetchFailed(format!(
            "{}: {label} must be a real directory, not a symlink: {e}",
            dir.display()
        ))
    })
}

pub(super) fn fetch_local_dir(dir: &Path, reference: &str) -> Result<FetchedBundle, FetchError> {
    let dir_fd = open_dir_nofollow(dir, "bundle source")?;
    fetch_local_dir_fd(dir_fd, dir, reference)
}

/// Opens `<base>/<bundle>` (and optional `<version>` subdir) strictly via descriptor-relative
/// `O_DIRECTORY | O_NOFOLLOW` opens so neither `<base>` (even with a trailing slash), `<bundle>`,
/// nor `<version>` can follow a symlink outside the configured local registry.
pub(super) fn fetch_local_registry_dir(
    base: &Path,
    bundle: &str,
    version: Option<&str>,
) -> Result<FetchedBundle, FetchError> {
    validate_local_bundle_filename(bundle)?;
    if let Some(ver) = version {
        validate_local_bundle_filename(ver)?;
    }
    let base_fd = open_dir_nofollow(base, "local registry root")?;
    let bundle_display = base.join(bundle);
    let bundle_fd = openat(
        &base_fd,
        bundle,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        FetchError::FetchFailed(format!(
            "{}: bundle directory must be a real directory, not a symlink: {e}",
            bundle_display.display()
        ))
    })?;
    if let Some(ver) = version {
        let ver_display = bundle_display.join(ver);
        match openat(
            &bundle_fd,
            ver,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(ver_fd) => {
                let reference = format!("file://{}", ver_display.display());
                return fetch_local_dir_fd(ver_fd, &ver_display, &reference);
            }
            Err(Errno::NOENT) => {}
            Err(e) => {
                return Err(FetchError::FetchFailed(format!(
                    "{}: version directory must be a real directory, not a symlink: {e}",
                    ver_display.display()
                )));
            }
        }
    }
    let reference = format!("file://{}", bundle_display.display());
    fetch_local_dir_fd(bundle_fd, &bundle_display, &reference)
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
        let reg_base = dir.path().join("registry");
        let bundle_dir = reg_base.join("bundle");
        std::fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
        std::fs::write(bundle_dir.join("ok.txt"), b"hello").expect("write ok");
        std::os::unix::fs::symlink(&outside, bundle_dir.join("link.txt")).expect("symlink");
        std::fs::create_dir_all(bundle_dir.join("subdir")).expect("mkdir subdir");
        let symlink_root = dir.path().join("bundle-link");
        std::os::unix::fs::symlink(&bundle_dir, &symlink_root).expect("symlink root");

        // Helper writing a complete, valid fetchable bundle payload into `dst`.
        let write_valid_payload = |dst: &Path| {
            let exe = b"#!/bin/sh\necho ok\n";
            let exe_sha = sha256_hex(exe);
            std::fs::create_dir_all(dst).expect("mkdir payload");
            std::fs::write(dst.join(MANIFEST), r#"{"bundle":"b","version":"1.0.0"}"#)
                .expect("manifest");
            std::fs::write(dst.join(SCHEMAS), "{}").expect("schemas");
            std::fs::write(
                dst.join(INSTALL),
                format!(
                    r#"{{"executable":"run","executable_sha256":"{exe_sha}","trust":"trusted"}}"#
                ),
            )
            .expect("install");
            std::fs::write(dst.join("run"), exe).expect("exe");
        };

        // Populate complete valid payloads in BOTH `bundle_dir` and `outside_bundle/1.0.0/` so
        // real-path fetches succeed AND every symlink test proves directory-open refusal!
        write_valid_payload(&bundle_dir);
        let outside_bundle = dir.path().join("escaped-bundle");
        let outside_ver = outside_bundle.join("1.0.0");
        write_valid_payload(&outside_ver);

        // Positive controls: real paths MUST fetch cleanly.
        assert_eq!(
            fetch_local_dir(&outside_ver, "file://real-ver")
                .expect("real outside_ver must fetch")
                .version,
            "1.0.0"
        );
        assert_eq!(
            fetch_local_registry_dir(&reg_base, "bundle", None)
                .expect("real reg_base/bundle must fetch")
                .version,
            "1.0.0"
        );

        // 1. Symlinked local registry base WITH a trailing slash MUST fail at directory open!
        let linked_base = dir.path().join("linked-registry");
        std::os::unix::fs::symlink(&reg_base, &linked_base).expect("symlink base");
        let linked_base_trailing = Path::new(&format!("{}/", linked_base.display())).to_path_buf();
        let base_err = fetch_local_registry_dir(&linked_base_trailing, "bundle", None)
            .expect_err("trailing-slash symlinked registry root MUST be refused");
        assert!(
            base_err.to_string().contains("not a symlink"),
            "expected directory-open symlink refusal for trailing-slash base, got {base_err}"
        );

        // 2. Symlinked <bundle> component pointing to a valid payload MUST fail at directory open!
        std::os::unix::fs::symlink(&outside_bundle, reg_base.join("linked-bundle"))
            .expect("symlink bundle dir");
        let bundle_err = fetch_local_registry_dir(&reg_base, "linked-bundle", Some("1.0.0"))
            .expect_err("openat O_NOFOLLOW must refuse symlinked <bundle> component");
        assert!(
            bundle_err.to_string().contains("not a symlink"),
            "expected directory-open symlink refusal for <bundle>, got {bundle_err}"
        );

        // 3. Symlinked <version> component pointing to a valid payload MUST fail at directory open!
        std::os::unix::fs::symlink(&outside_ver, bundle_dir.join("1.0.0"))
            .expect("symlink version dir");
        let ver_err = fetch_local_registry_dir(&reg_base, "bundle", Some("1.0.0"))
            .expect_err("openat O_NOFOLLOW must refuse symlinked <version> component");
        assert!(
            ver_err.to_string().contains("not a symlink"),
            "expected directory-open symlink refusal for <version>, got {ver_err}"
        );

        // 4. Trailing-slash symlinked direct bundle dir MUST also fail at directory open!
        let symlink_root_trailing =
            Path::new(&format!("{}/", symlink_root.display())).to_path_buf();
        let direct_err = fetch_local_dir(&symlink_root_trailing, "file://bundle-link/")
            .expect_err("trailing-slash symlinked bundle dir must be refused");
        assert!(
            direct_err.to_string().contains("not a symlink"),
            "expected directory-open symlink refusal for direct dir, got {direct_err}"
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
        // Portable POSIX FIFO check (works on both Linux and macOS without platform-gated mknodat).
        let fifo_path = bundle_dir.join("pipe.txt");
        let mut mkfifo = std::process::Command::new("mkfifo");
        mkfifo.arg(&fifo_path);
        let out = crate::output_std(&mut mkfifo).expect("mkfifo");
        assert!(out.status.success(), "mkfifo failed: {:?}", out.status);
        assert!(
            read_local_bundle_bytes_required(fd, &bundle_dir, "pipe.txt").is_err(),
            "O_NONBLOCK + fstat RegularFile must reject FIFO without blocking"
        );
    }
}
