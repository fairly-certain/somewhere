use std::io::Read as _;
use std::path::Path;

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

/// Opens `name` inside `dir_canon` with `O_NOFOLLOW`, validates `fstat` (`is_file`) on the
/// ALREADY-OPEN file descriptor, and reads from that exact descriptor (zero pathname TOCTOU).
fn read_local_bundle_bytes(dir_canon: &Path, name: &str) -> Result<Vec<u8>, FetchError> {
    validate_local_bundle_filename(name)?;
    let path = dir_canon.join(name);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "read-only O_NOFOLLOW open for TOCTOU-free local bundle fetch"
    )]
    let mut file = opts
        .open(&path)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(FetchError::FetchFailed(format!(
            "{}: must be a regular file, not a symlink or directory",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", path.display())))?;
    Ok(bytes)
}

fn read_local_bundle_string(dir_canon: &Path, name: &str) -> Result<String, FetchError> {
    let bytes = read_local_bundle_bytes(dir_canon, name)?;
    String::from_utf8(bytes).map_err(|e| {
        FetchError::FetchFailed(format!(
            "{}: invalid UTF-8: {e}",
            dir_canon.join(name).display()
        ))
    })
}

pub(super) fn fetch_local_dir(dir: &Path, reference: &str) -> Result<FetchedBundle, FetchError> {
    let dir_meta = std::fs::symlink_metadata(dir)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", dir.display())))?;
    if !dir_meta.is_dir() {
        return Err(FetchError::FetchFailed(format!(
            "{}: bundle source is not a directory",
            dir.display()
        )));
    }
    let dir_canon = std::fs::canonicalize(dir)
        .map_err(|e| FetchError::FetchFailed(format!("{}: {e}", dir.display())))?;
    let manifest_json = read_local_bundle_string(&dir_canon, MANIFEST)?;
    let schemas_json = read_local_bundle_string(&dir_canon, SCHEMAS)?;
    let mut executable_name = None;
    let mut signer = None;
    match read_local_bundle_string(&dir_canon, INSTALL) {
        Ok(install_str) => {
            let install: installed::Install = serde_json::from_str(&install_str)
                .map_err(|e| FetchError::FetchFailed(format!("install.json: {e}")))?;
            executable_name = Some(install.executable);
            signer = install.signer;
        }
        Err(_) if !dir_canon.join(INSTALL).exists() => {}
        Err(e) => return Err(e),
    }
    let exe_name = executable_name.ok_or_else(|| {
        FetchError::FetchFailed(format!(
            "{}: missing install.json executable",
            dir.display()
        ))
    })?;
    validate_local_bundle_filename(&exe_name)?;
    let executable_bytes = read_local_bundle_bytes(&dir_canon, &exe_name)?;
    let executable_sha256 = sha256_hex(&executable_bytes);
    let parsed_manifest: serde_json::Value = serde_json::from_str(&manifest_json)
        .map_err(|e| FetchError::FetchFailed(format!("manifest.json: {e}")))?;
    let version = parsed_manifest["version"]
        .as_str()
        .unwrap_or("0.0.0")
        .to_owned();
    let read_opt = |name: &str| -> Result<Option<String>, FetchError> {
        match read_local_bundle_string(&dir_canon, name) {
            Ok(s) => Ok(Some(s)),
            Err(_) if std::fs::symlink_metadata(dir_canon.join(name)).is_err() => Ok(None),
            Err(e) => Err(e),
        }
    };
    Ok(FetchedBundle {
        manifest_json,
        schemas_json,
        executable_name: exe_name,
        executable_sha256,
        executable_bytes,
        bundle_sig: read_opt(SIGNATURE)?,
        conformance_json: read_opt(sw_extensions::class::CONFORMANCE)?,
        conformance_sig: read_opt(CONFORMANCE_SIGNATURE)?,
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
    fn read_local_bundle_bytes_rejects_symlinks_and_directories_via_fd() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("secret.txt");
        std::fs::write(&outside, b"secret-data").expect("write outside");
        let bundle_dir = dir.path().join("bundle");
        std::fs::create_dir_all(&bundle_dir).expect("mkdir bundle");
        std::fs::write(bundle_dir.join("ok.txt"), b"hello").expect("write ok");
        std::os::unix::fs::symlink(&outside, bundle_dir.join("link.txt")).expect("symlink");
        std::fs::create_dir_all(bundle_dir.join("subdir")).expect("mkdir subdir");

        let canon = std::fs::canonicalize(&bundle_dir).expect("canon");
        assert_eq!(
            read_local_bundle_bytes(&canon, "ok.txt").expect("regular file"),
            b"hello"
        );
        assert!(
            read_local_bundle_bytes(&canon, "link.txt").is_err(),
            "O_NOFOLLOW must refuse symlink"
        );
        assert!(
            read_local_bundle_bytes(&canon, "subdir").is_err(),
            "fstat is_file check must refuse directory"
        );
        assert!(
            read_local_bundle_bytes(&canon, "../secret.txt").is_err(),
            "path traversal filename must be refused"
        );
    }
}
