//! User-wide `rustc-wrapper` (e.g. `sccache`) preflight.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::ChecksError;

/// Recovery advice printed when the configured `rustc-wrapper` fails to run.
pub const WRAPPER_RECOVERY: &str = "run make sccache-unset, which needs no cargo, or prefix one build with RUSTC_WRAPPER= (docs/contributing/README.md, \"sccache for every build\")";

#[derive(Debug, Deserialize)]
struct UserCargoConfig {
    #[serde(default)]
    build: UserCargoBuild,
}

#[derive(Debug, Default, Deserialize)]
struct UserCargoBuild {
    #[serde(default, rename = "rustc-wrapper")]
    rustc_wrapper: String,
}

/// Callback executing `<wrapper> --version` for the rustc-wrapper preflight.
pub type RunVersionFn<'a> = &'a dyn Fn(&str, &[&str]) -> Result<(), String>;

/// Checks that any configured `rustc-wrapper` executes `--version` cleanly.
pub fn wrapper_preflight(
    cargo_home: &Path,
    lookup_env: &dyn Fn(&str) -> Option<String>,
    run_version: RunVersionFn<'_>,
) -> Result<(), ChecksError> {
    let mut wrapper = String::new();
    let mut source = String::new();
    for var in ["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"] {
        if let Some(val) = lookup_env(var) {
            if val.is_empty() {
                return Ok(());
            }
            wrapper = val;
            source = var.to_owned();
            break;
        }
    }
    if wrapper.is_empty() && !cargo_home.as_os_str().is_empty() {
        let path = cargo_home.join("config.toml");
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(cfg) = toml::from_str::<UserCargoConfig>(&text)
            && !cfg.build.rustc_wrapper.is_empty()
        {
            wrapper = cfg.build.rustc_wrapper;
            source = path.to_string_lossy().into_owned();
        }
    }
    if wrapper.is_empty() {
        return Ok(());
    }
    if let Err(err) = run_version(&wrapper, &["--version"]) {
        return Err(ChecksError::Message(format!(
            "{source} makes {wrapper} the rustc wrapper, and it does not run ({err}), so every Cargo build would fail: {WRAPPER_RECOVERY}"
        )));
    }
    Ok(())
}

/// Resolves `CARGO_HOME`, falling back to `$HOME/.cargo`, or empty path when unset.
pub fn cargo_home(lookup_env: &dyn Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(h) = lookup_env("CARGO_HOME")
        && !h.is_empty()
    {
        return PathBuf::from(h);
    }
    if let Some(h) = lookup_env("HOME")
        && !h.is_empty()
    {
        return PathBuf::from(h).join(".cargo");
    }
    PathBuf::new()
}
