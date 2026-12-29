//! Linker preflight for Linux x86_64 Cargo builds (mold and `RUSTUP_TOOLCHAIN=ohm` wild).

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::ChecksError;

/// Committed Cargo configuration path relative to repo root.
pub const CARGO_CONFIG: &str = ".cargo/config.toml";
/// Committed dist Cargo configuration path relative to repo root.
pub const DIST_CONFIG: &str = ".cargo/dist.toml";
/// Rustflag in `.cargo/config.toml` that selects mold on Linux x86_64.
pub const MOLD_FLAG: &str = "link-arg=-fuse-ld=mold";
/// Ubuntu install command printed when `ld.mold` is missing.
pub const MOLD_INSTALL: &str = "sudo apt install mold";

const MOLD_LINKER: &str = "ld.mold";

/// Checks linker availability on Linux x86_64 when `.cargo/config.toml` selects mold.
///
/// Accepts both Go (`"amd64"`) and Rust (`"x86_64"`) architecture names.
pub fn linker_preflight(
    root: &Path,
    goos: &str,
    goarch: &str,
    look_path: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<(), ChecksError> {
    linker_preflight_with_env(root, goos, goarch, look_path, &|k| std::env::var(k).ok())
}

/// Checks linker availability using an injected environment lookup (for tests and `ohm` wild handling).
pub fn linker_preflight_with_env(
    root: &Path,
    goos: &str,
    goarch: &str,
    look_path: &dyn Fn(&str) -> Option<PathBuf>,
    lookup_env: &dyn Fn(&str) -> Option<String>,
) -> Result<(), ChecksError> {
    if goos != "linux" || !matches!(goarch, "amd64" | "x86_64") {
        return Ok(());
    }
    let data = match std::fs::read_to_string(root.join(CARGO_CONFIG)) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(ChecksError::Message(format!("read {CARGO_CONFIG}: {e}")));
        }
    };
    if !data.contains(MOLD_FLAG) {
        return Ok(());
    }
    // Ohm toolchain can link with wild instead of mold on Linux x86_64.
    if lookup_env("RUSTUP_TOOLCHAIN").as_deref() == Some("ohm")
        && (look_path("ld.wild").is_some() || look_path("wild").is_some())
    {
        return Ok(());
    }
    if look_path(MOLD_LINKER).is_none() {
        return Err(ChecksError::Message(format!(
            "{CARGO_CONFIG} links Linux x86_64 builds with mold, and no {MOLD_LINKER} is on PATH (not found): install it with `{MOLD_INSTALL}` (docs/contributing/README.md, \"The mold linker\")"
        )));
    }
    Ok(())
}
