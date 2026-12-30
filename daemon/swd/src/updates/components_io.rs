//! Safe file reading, SHA-256 hashing, versioned binary path matching, and `/proc` command-line
//! helpers for component receipt scanning and `dev-override.json`.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use super::components::ComponentReceipt;

/// Maximum size of `dev-override.json` or a single component receipt JSON file.
pub(super) const MAX_RECEIPT_BYTES: usize = 64 * 1024;

/// Safety cap when hashing a running executable to detect stale processes.
const MAX_BINARY_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum bytes read from `/proc/<pid>/cmdline`.
const MAX_CMDLINE_BYTES: usize = 16 * 1024;

/// Upper bound on `/proc` directory entries inspected per check.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) const MAX_PROC_ENTRIES: usize = 4096;

/// Verifies every directory component strictly below `home` up to and including `dir` is a real
/// directory (not a symlink or non-directory). Returns `Ok(false)` when an ancestor does not exist.
pub(super) fn ensure_no_symlink_ancestors(home: &Path, dir: &Path) -> Result<bool, String> {
    let rel = dir.strip_prefix(home).map_err(|_| {
        format!(
            "{} is outside expected home root {}",
            dir.display(),
            home.display()
        )
    })?;
    let mut cur = home.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "{}: ancestor directory is a symlink",
                        cur.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "{}: ancestor path is not a directory",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("{}: {e}", cur.display())),
        }
    }
    Ok(true)
}

fn open_regular_file(path: &Path, max_bytes: usize) -> Result<Option<File>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("{}: refuses symlink", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!("{}: exceeds {max_bytes} bytes", path.display()));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "read-only open with O_NOFOLLOW | O_NONBLOCK; sw_store::durable is for writes"
    )]
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let fmeta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(format!("{}: exceeds {max_bytes} bytes", path.display()));
    }
    Ok(Some(file))
}

/// Validates ancestor directories under `home` contain no symlinks, verifies `path` is a regular
/// file within `max_bytes` (opened with `O_NOFOLLOW | O_NONBLOCK` on Unix), and reads UTF-8 text.
/// Returns `Ok(None)` when absent.
pub(super) fn read_regular_file_under(
    home: &Path,
    path: &Path,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{}: missing parent directory", path.display()))?;
    if !ensure_no_symlink_ancestors(home, parent)? {
        return Ok(None);
    }
    let Some(file) = open_regular_file(path, max_bytes)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!("{}: exceeds {max_bytes} bytes", path.display()));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| format!("{}: invalid UTF-8: {e}", path.display()))
}

/// Normalises an optional `sha256:`-prefixed hex digest into 64 lowercase hex characters.
pub(super) fn normalize_sha256(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(hex.to_ascii_lowercase())
}

/// Streams a file into SHA-256 (lowercase hex), bounded by `MAX_BINARY_BYTES`.
pub(super) fn sha256_file(path: &Path) -> std::io::Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file.take(MAX_BINARY_BYTES + 1));
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_BINARY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("binary exceeds {MAX_BINARY_BYTES} bytes"),
            ));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(unix)]
pub(super) fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
pub(super) fn is_executable(meta: &fs::Metadata) -> bool {
    meta.is_file()
}

#[cfg(unix)]
pub(super) fn file_id(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
pub(super) fn file_id(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

pub(super) fn strip_deleted_suffix(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_suffix(" (deleted)") {
        Some(stripped) => PathBuf::from(stripped),
        None => path.to_path_buf(),
    }
}

/// Returns the versioned releases/versions root directory for:
/// - `<root>/releases/<version>/<binary>`
/// - `<root>/releases/<version>/<platform>/<binary>`
/// - `<root>/versions/<version>/<binary>`
fn versioned_root_for(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let grandparent = parent.parent()?;
    if matches!(
        grandparent.file_name().and_then(OsStr::to_str),
        Some("releases" | "versions")
    ) {
        return Some(grandparent.to_path_buf());
    }
    let great_grandparent = grandparent.parent()?;
    if great_grandparent.file_name() == Some(OsStr::new("releases")) {
        return Some(great_grandparent.to_path_buf());
    }
    None
}

/// Matches a running executable path (from `/proc/<pid>/exe` or `current_exe()`) against a
/// component receipt, including symlink-flipped `releases/<ver>/<platform>/<bin>`,
/// `releases/<ver>/<bin>`, and `versions/<ver>/<bin>` paths.
pub(super) fn exe_matches_receipt(exe: &Path, receipt: &ComponentReceipt) -> bool {
    let Some(installed_raw) = receipt.installed_path.as_deref().map(str::trim) else {
        return false;
    };
    if installed_raw.is_empty() {
        return false;
    }
    let clean_exe = strip_deleted_suffix(exe);
    let installed = Path::new(installed_raw);
    if clean_exe == installed {
        return true;
    }
    let installed_name = installed.file_name();
    let installed_canon = fs::canonicalize(installed).ok();
    let expected_name =
        installed_name.or_else(|| installed_canon.as_deref().and_then(Path::file_name));
    if let Some(canon) = installed_canon.as_deref()
        && (clean_exe == canon
            || (clean_exe.file_name() == expected_name
                && fs::canonicalize(&clean_exe).ok().as_deref() == Some(canon)))
    {
        return true;
    }
    if let Some(name) = expected_name
        && clean_exe.file_name() == Some(name)
        && let Some(exe_root) = versioned_root_for(&clean_exe)
    {
        let inst_root = installed_canon
            .as_deref()
            .and_then(versioned_root_for)
            .or_else(|| versioned_root_for(installed));
        if let Some(inst_root) = inst_root {
            if exe_root == inst_root {
                return true;
            }
            let exe_root_canon = fs::canonicalize(&exe_root).unwrap_or(exe_root);
            let inst_root_canon = fs::canonicalize(&inst_root).unwrap_or(inst_root);
            if exe_root_canon == inst_root_canon {
                return true;
            }
        }
    }
    false
}

/// Reads NUL-separated argv entries from `<proc_entry>/cmdline`, bounded by `MAX_CMDLINE_BYTES`.
pub(super) fn read_proc_cmdline(proc_entry: &Path) -> Vec<String> {
    let Ok(file) = File::open(proc_entry.join("cmdline")) else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_CMDLINE_BYTES as u64)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Vec::new();
    }
    bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

pub(super) fn is_serve_artifacts_cmdline(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| a == "--serve-artifacts")
}

fn artifact_cache_swd_receipt(receipt: &ComponentReceipt) -> Option<ComponentReceipt> {
    if receipt.component != "sw-artifact-cache" {
        return None;
    }
    let installed = receipt.installed_path.as_deref().map(str::trim)?;
    let path = Path::new(installed);
    if path.file_name() == Some(OsStr::new("sw-artifact-cache")) {
        let mut alt = receipt.clone();
        alt.installed_path = Some(path.with_file_name("swd").display().to_string());
        Some(alt)
    } else {
        None
    }
}

/// Matches a running process against a receipt while strictly separating `swd --serve-artifacts`
/// (`sw-artifact-cache`) from `swd`, so a healthy `swd` never conceals a stale artifact cache.
pub(super) fn proc_matches_receipt(
    exe_target: &Path,
    cmdline_args: &[String],
    receipt: &ComponentReceipt,
) -> bool {
    let clean_exe = strip_deleted_suffix(exe_target);
    let is_swd_exe = clean_exe.file_name() == Some(OsStr::new("swd"));
    let is_swd_artifact_cache = is_swd_exe && is_serve_artifacts_cmdline(cmdline_args);
    if is_swd_artifact_cache {
        if receipt.component != "sw-artifact-cache" {
            return false;
        }
        return exe_matches_receipt(&clean_exe, receipt)
            || artifact_cache_swd_receipt(receipt)
                .is_some_and(|alt| exe_matches_receipt(&clean_exe, &alt));
    }
    if receipt.component == "sw-artifact-cache" && is_swd_exe {
        return false;
    }
    exe_matches_receipt(&clean_exe, receipt)
}
