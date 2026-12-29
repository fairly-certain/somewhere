//! Trust checks, foreign-binary collision guards, and PATH shadow detection for symlinks.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::version;

use crate::layout::current_link;

/// Checks if `path` is an optional symlink pointing to a trusted managed release target.
pub fn optional_trusted_link(
    path: &Path,
    root: &Path,
    platform: &str,
) -> CliResult<Option<PathBuf>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => trusted_link(path, root, platform).map(Some),
        Ok(_) => Err(CliError::new(
            "SW_UPDATE_COLLISION",
            format!(
                "refusing to replace unrelated rollback path {}",
                path.display()
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(
            CliError::new("SW_UPDATE_ACTIVATE_FAILED", "cannot inspect rollback link")
                .with_cause(e),
        ),
    }
}

/// Verifies `path` is a symlink pointing to a trusted managed target under `root`.
pub fn trusted_link(path: &Path, root: &Path, platform: &str) -> CliResult<PathBuf> {
    let raw_target = fs::read_link(path).map_err(|e| {
        CliError::new(
            "SW_UPDATE_ACTIVATE_FAILED",
            format!("read link {}", path.display()),
        )
        .with_cause(e)
    })?;
    let target = if raw_target.is_absolute() {
        raw_target
    } else {
        path.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(raw_target)
    };
    let clean_target = normalize_lexical(&target);
    let clean_root = normalize_lexical(root);
    let rel = clean_target.strip_prefix(&clean_root).map_err(|_| {
        CliError::new(
            "SW_UPDATE_COLLISION",
            format!("refusing unrelated Somewhere link {}", path.display()),
        )
    })?;
    let parts: Vec<&str> = rel.iter().filter_map(|c| c.to_str()).collect();
    match parts.as_slice() {
        ["current", plat, bin] if *plat == platform && matches!(*bin, "somewhere" | "forge") => {
            let _ = trusted_link(&current_link(root), root, platform)?;
            let resolved = fs::canonicalize(&clean_target).map_err(|e| {
                CliError::new("SW_UPDATE_COLLISION", format!("resolve {}", path.display()))
                    .with_cause(e)
            })?;
            verify_executable_regular_file(&resolved, path)?;
            Ok(clean_target)
        }
        ["releases", dir] if managed_release_dir(dir) => {
            let resolved = fs::canonicalize(&clean_target).map_err(|e| {
                CliError::new("SW_UPDATE_COLLISION", format!("resolve {}", path.display()))
                    .with_cause(e)
            })?;
            let bin = if resolved.join(platform).join("somewhere").exists() {
                resolved.join(platform).join("somewhere")
            } else {
                resolved.join(platform).join("forge")
            };
            verify_executable_regular_file(&bin, path)?;
            Ok(clean_target)
        }
        ["releases", dir, plat, bin]
            if managed_release_dir(dir)
                && *plat == platform
                && matches!(*bin, "somewhere" | "forge") =>
        {
            verify_executable_regular_file(&clean_target, path)?;
            Ok(clean_target)
        }
        ["versions", ver, plat, bin]
            if managed_name(ver) && *plat == platform && matches!(*bin, "somewhere" | "forge") =>
        {
            verify_executable_regular_file(&clean_target, path)?;
            Ok(clean_target)
        }
        _ => Err(CliError::new(
            "SW_UPDATE_COLLISION",
            format!("refusing unrelated Somewhere link {}", path.display()),
        )),
    }
}

/// Checks whether `link_path` is absent (`(None, false)`) or a symlink managed under `root`.
pub fn is_managed_bin_link(link_path: &Path, root: &Path) -> CliResult<(Option<PathBuf>, bool)> {
    let meta = match fs::symlink_metadata(link_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((None, false)),
        Err(e) => {
            return Err(CliError::new(
                "SW_UPDATE_ACTIVATE_FAILED",
                format!("cannot inspect {}", link_path.display()),
            )
            .with_cause(e));
        }
    };
    if !meta.file_type().is_symlink() {
        return Err(CliError::new(
            "SW_UPDATE_COLLISION",
            format!("refusing unrelated executable {}", link_path.display()),
        ));
    }
    let raw_target = fs::read_link(link_path).map_err(|e| {
        CliError::new(
            "SW_UPDATE_ACTIVATE_FAILED",
            format!("read symlink {}", link_path.display()),
        )
        .with_cause(e)
    })?;
    let abs = if raw_target.is_absolute() {
        raw_target.clone()
    } else {
        link_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&raw_target)
    };
    let clean_abs = normalize_lexical(&abs);
    let clean_root = normalize_lexical(root);
    let Ok(rel) = clean_abs.strip_prefix(&clean_root) else {
        return Err(CliError::new(
            "SW_UPDATE_COLLISION",
            format!("refusing unrelated Somewhere link {}", link_path.display()),
        ));
    };
    let parts: Vec<&str> = rel.iter().filter_map(|c| c.to_str()).collect();
    if parts.len() >= 2 && matches!(parts[0], "current" | "releases" | "versions" | "daemons") {
        // When the target resolves on disk, also ensure no intermediate symlink escapes root.
        if let (Ok(real_root), Ok(real_target)) =
            (fs::canonicalize(&clean_root), fs::canonicalize(&clean_abs))
            && !real_target.starts_with(&real_root)
        {
            return Err(CliError::new(
                "SW_UPDATE_COLLISION",
                format!(
                    "refusing Somewhere link {} resolving outside install root",
                    link_path.display()
                ),
            ));
        }
        Ok((Some(raw_target), true))
    } else {
        Err(CliError::new(
            "SW_UPDATE_COLLISION",
            format!("refusing unrelated Somewhere link {}", link_path.display()),
        ))
    }
}

/// Checks whether a daemon binary link (`~/.local/bin/swd` or `forged`) is absent or a
/// symlink strictly resolving under `<root>/current/`, `<root>/daemons/`, or `<root>/releases/`.
pub fn is_managed_swd_link(link_path: &Path, root: &Path) -> CliResult<(Option<PathBuf>, bool)> {
    let (target_opt, existed) = is_managed_bin_link(link_path, root)?;
    let Some(raw_target) = target_opt else {
        return Ok((None, false));
    };
    let abs = if raw_target.is_absolute() {
        raw_target.clone()
    } else {
        link_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&raw_target)
    };
    let clean_abs = normalize_lexical(&abs);
    let clean_root = normalize_lexical(root);
    let rel = clean_abs.strip_prefix(&clean_root).map_err(|_| {
        CliError::new(
            "SW_UPDATE_COLLISION",
            format!("refusing unrelated daemon link {}", link_path.display()),
        )
    })?;
    let parts: Vec<&str> = rel.iter().filter_map(|c| c.to_str()).collect();
    if parts.len() >= 2 && matches!(parts[0], "current" | "daemons" | "releases") {
        Ok((Some(raw_target), existed))
    } else {
        Err(CliError::new(
            "SW_UPDATE_COLLISION",
            format!("refusing unrelated daemon link {}", link_path.display()),
        ))
    }
}

/// Checks if another executable `sw` precedes `sw_link`'s directory on `path_env`.
pub fn shadowed_sw_on_path(path_env: &str, sw_link: &Path, root: &Path) -> Option<String> {
    let bin_dir = sw_link.parent()?;
    let resolved_root = fs::canonicalize(root).ok();
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if dir == bin_dir {
            return None;
        }
        let candidate = dir.join("sw");
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || !is_exec_file(&meta) {
            continue;
        }
        if let (Some(rr), Ok(rc)) = (&resolved_root, fs::canonicalize(&candidate))
            && rc.starts_with(rr)
        {
            continue;
        }
        return Some(candidate.display().to_string());
    }
    None
}

/// Verifies `file_path` is a regular executable file.
#[cfg(unix)]
pub fn verify_executable_regular_file(file_path: &Path, link_path: &Path) -> CliResult<()> {
    let meta = fs::symlink_metadata(file_path).map_err(|e| {
        CliError::new(
            "SW_UPDATE_LINK_INVALID",
            format!("missing target for {}", link_path.display()),
        )
        .with_cause(e)
    })?;
    if !meta.file_type().is_file() || !is_exec_file(&meta) {
        return Err(CliError::new(
            "SW_UPDATE_COLLISION",
            format!("non-executable target for {}", link_path.display()),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn is_exec_file(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    meta.permissions().mode() & 0o111 != 0
}

/// Returns true if `name` has the form `<managed_name>-<12 lowercase hex>`.
pub fn managed_release_dir(name: &str) -> bool {
    split_release_dir_version(name).is_some_and(managed_name)
}

/// Splits `<version>-<12-hex>` into `<version>`.
pub fn split_release_dir_version(name: &str) -> Option<&str> {
    if name.len() <= 13 {
        return None;
    }
    let idx = name.len() - 13;
    if name.as_bytes()[idx] != b'-' {
        return None;
    }
    name[idx + 1..]
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        .then_some(&name[..idx])
}

/// Returns true if `value` is a channel release or local dev build name.
pub fn managed_name(value: &str) -> bool {
    version::is_stable_release(value)
        || version::is_beta_release(value)
        || version::is_canary_release(value)
        || version::is_local_build(value)
}

/// Extracts the release version from a target path under `releases/` or `versions/`.
pub fn version_from_target(target: &str) -> String {
    let parts: Vec<&str> = Path::new(target)
        .iter()
        .filter_map(|c| c.to_str())
        .collect();
    for (idx, part) in parts.iter().enumerate() {
        if *part == "releases"
            && let Some(next) = parts.get(idx + 1)
        {
            return split_release_dir_version(next).unwrap_or(next).to_owned();
        }
        if *part == "versions"
            && let Some(next) = parts.get(idx + 1)
        {
            return (*next).to_owned();
        }
    }
    "unknown".to_owned()
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}
