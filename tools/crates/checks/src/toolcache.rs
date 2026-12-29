//! Cache compiled `golangci-lint` binaries under `$XDG_CACHE_HOME/somewhere/tools/`.

use std::path::{Path, PathBuf};

use sw_tools_core::atomic::{ensure_dir, write_atomic};
#[cfg(unix)]
use sw_tools_core::fs::{flock_exclusive, flock_unlock, open_lock_file};
use sw_tools_core::process::{CommandSpec, run_captured};

/// Module prefix matched when caching `golangci-lint` `go run` steps.
pub const GOLANGCI_LINT_PKG_PREFIX: &str =
    "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@";

/// Validates that a version token matches `^[A-Za-z0-9._-]+$`.
pub fn is_safe_version(version: &str) -> bool {
    !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Replaces unsafe characters with `_`.
pub fn sanitize_version_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Returns the cache path for a compiled `golangci-lint` binary.
pub fn golangci_lint_cache_path(cache_dir: &Path, version: &str) -> PathBuf {
    let os = go_os();
    let arch = go_arch();
    let mut name = format!(
        "golangci-lint-{}-{os}-{arch}-rust{}",
        sanitize_version_token(version),
        sanitize_version_token(env!("CARGO_PKG_VERSION"))
    );
    if os == "windows" {
        name.push_str(".exe");
    }
    cache_dir.join(name)
}

fn go_os() -> &'static str {
    crate::cli::host_goos(std::env::consts::OS)
}

fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Returns the directory holding cached tools.
pub fn tool_cache_dir() -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_CACHE_HOME") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(std::env::var_os("HOME")?).join(".cache"),
    };
    Some(base.join("somewhere").join("tools"))
}

/// Returns true when `path` is a regular file with any executable bit set.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Rewrites `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@<ver> ...`
/// to invoke a cached compiled binary. Any error falls back transparently to `args`.
pub fn resolve_cached_tool_args(root: &Path, step_dir: &str, args: &[String]) -> Vec<String> {
    if args.len() < 3 || args[0] != "go" || args[1] != "run" {
        return args.to_vec();
    }
    let Some(version) = args[2].strip_prefix(GOLANGCI_LINT_PKG_PREFIX) else {
        return args.to_vec();
    };
    if !is_safe_version(version) {
        return args.to_vec();
    }
    let Some(cache_dir) = tool_cache_dir() else {
        return args.to_vec();
    };
    let work_dir = if step_dir.is_empty() {
        root.to_path_buf()
    } else {
        root.join(step_dir)
    };
    let install = |pkg: &str, gobin: &Path| -> Result<(), String> {
        let spec = CommandSpec::new("go")
            .args(["install", pkg])
            .cwd(&work_dir)
            .env("GOBIN", gobin);
        let out = run_captured(&spec).map_err(|e| e.to_string())?;
        if !out.success {
            return Err(format!("install {pkg}: {}", out.stderr_trimmed()));
        }
        Ok(())
    };
    let Ok(bin_path) = ensure_golangci_lint(&cache_dir, version, &install) else {
        return args.to_vec();
    };
    let mut out = Vec::with_capacity(args.len() - 2);
    out.push(bin_path.to_string_lossy().into_owned());
    out.extend(args[3..].iter().cloned());
    out
}

/// Installs `golangci-lint@version` into `cache_dir` using a file lock and atomic write.
pub fn ensure_golangci_lint(
    cache_dir: &Path,
    version: &str,
    install: &dyn Fn(&str, &Path) -> Result<(), String>,
) -> Result<PathBuf, String> {
    let bin_path = golangci_lint_cache_path(cache_dir, version);
    if is_executable_file(&bin_path) {
        return Ok(bin_path);
    }
    ensure_dir(cache_dir, 0o750).map_err(|e| e.to_string())?;
    let lock_path = PathBuf::from(format!("{}.lock", bin_path.to_string_lossy()));
    #[cfg(unix)]
    let lock_file = open_lock_file(&lock_path, 0o600, 0o700).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    let _ = flock_exclusive(&lock_file, false).map_err(|e| e.to_string())?;
    #[cfg(not(unix))]
    let _ = lock_path;

    let result = (|| -> Result<PathBuf, String> {
        if is_executable_file(&bin_path) {
            return Ok(bin_path.clone());
        }
        let stamp = sw_tools_core::time::monotonic_elapsed().as_nanos();
        let tmp_dir = cache_dir.join(format!(".build-{}-{stamp}", std::process::id()));
        ensure_dir(&tmp_dir, 0o750).map_err(|e| e.to_string())?;
        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _guard = TempDirGuard(tmp_dir.clone());
        let pkg = format!("{GOLANGCI_LINT_PKG_PREFIX}{version}");
        install(&pkg, &tmp_dir)?;
        let built_name = if go_os() == "windows" {
            "golangci-lint.exe"
        } else {
            "golangci-lint"
        };
        let data = std::fs::read(tmp_dir.join(built_name)).map_err(|e| e.to_string())?;
        write_atomic(&bin_path, &data, 0o750, 0o750).map_err(|e| e.to_string())?;
        Ok(bin_path.clone())
    })();

    #[cfg(unix)]
    let _ = flock_unlock(&lock_file);
    result
}
