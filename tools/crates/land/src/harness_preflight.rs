//! Linker preflight, rustc wrapper preflight, and dependency-file guard for harness builds.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sw_tools_core::process::{CommandSpec, look_path, run_captured};

use crate::LandError;
use crate::harness_key::{HARNESS_FILES, HARNESS_FOLDERS, TESTS_FOLDER};
use crate::harness_meta::{CARGO_CONFIG, Crate, cargo_home};

const MOLD_FLAG: &str = "link-arg=-fuse-ld=mold";
const MOLD_LINKER: &str = "ld.mold";
const MOLD_INSTALL: &str = "sudo apt install mold";
const WRAPPER_RECOVERY: &str = "run make sccache-unset, which needs no cargo, or prefix one build with RUSTC_WRAPPER= (docs/contributing/README.md, \"sccache for every build\")";

/// Checks that `ld.mold` is on `PATH` on Linux x86_64 when `.cargo/config.toml` specifies mold.
pub(crate) fn linker_preflight(root: &Path) -> Result<(), LandError> {
    if std::env::consts::OS != "linux" || std::env::consts::ARCH != "x86_64" {
        return Ok(());
    }
    let config_path = root.join(CARGO_CONFIG);
    let data = match std::fs::read_to_string(&config_path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(LandError::Message(format!(
                "{}: {e}",
                config_path.display()
            )));
        }
    };
    if !data.contains(MOLD_FLAG) {
        return Ok(());
    }
    if look_path(MOLD_LINKER).is_none() {
        return Err(LandError::Message(format!(
            "{CARGO_CONFIG} links Linux x86_64 builds with mold, and no {MOLD_LINKER} is on PATH: install it with `{MOLD_INSTALL}` (docs/contributing/README.md, \"The mold linker\")"
        )));
    }
    Ok(())
}

/// Checks that the configured `rustc-wrapper` executes cleanly (`--version` within 5 seconds).
pub(crate) fn wrapper_preflight(root: &Path) -> Result<(), LandError> {
    let mut wrapper = String::new();
    let mut source = String::new();
    for var in ["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"] {
        if let Ok(val) = std::env::var(var) {
            if val.is_empty() {
                return Ok(());
            }
            wrapper = val;
            source = var.to_owned();
            break;
        }
    }
    if wrapper.is_empty()
        && let Some(home) = cargo_home()
    {
        let cfg_path = home.join("config.toml");
        if let Ok(text) = std::fs::read_to_string(&cfg_path)
            && let Some(w) = parse_build_rustc_wrapper(&text)
        {
            wrapper = w;
            source = cfg_path.to_string_lossy().into_owned();
        }
    }
    if wrapper.is_empty() {
        return Ok(());
    }
    let spec = CommandSpec::new(&wrapper)
        .cwd(root)
        .arg("--version")
        .timeout(Duration::from_secs(5));
    let out = run_captured(&spec).map_err(|e| {
        LandError::Message(format!(
            "{source} makes {wrapper} the rustc wrapper, and it does not run ({e}), so every Cargo build would fail: {WRAPPER_RECOVERY}"
        ))
    })?;
    if !out.success {
        return Err(LandError::Message(format!(
            "{source} makes {wrapper} the rustc wrapper, and it does not run (exit {}: {}), so every Cargo build would fail: {WRAPPER_RECOVERY}",
            out.code,
            out.stderr_trimmed()
        )));
    }
    Ok(())
}

fn parse_build_rustc_wrapper(text: &str) -> Option<String> {
    let mut in_build = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let name = line.split(']').next().unwrap_or("");
            in_build = name.trim_matches(|c| c == '[' || c == ' ') == "build";
            continue;
        }
        if in_build
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "rustc-wrapper"
        {
            let cleaned = v
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(|c| c == '"' || c == '\'');
            if !cleaned.is_empty() {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

/// Parses dependencies listed on the first rule of a make-style `.d` file.
pub(crate) fn dep_paths(text: &str) -> Vec<String> {
    let first = text.split('\n').next().unwrap_or("");
    let Some((_, deps)) = first.split_once(": ") else {
        return Vec::new();
    };
    let bytes = deps.as_bytes();
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b' ' {
            cur.push(b' ');
            i += 2;
        } else if bytes[i] == b' ' {
            if !cur.is_empty() {
                out.push(String::from_utf8_lossy(&cur).into_owned());
                cur.clear();
            }
            i += 1;
        } else {
            cur.push(bytes[i]);
            i += 1;
        }
    }
    if !cur.is_empty() {
        out.push(String::from_utf8_lossy(&cur).into_owned());
    }
    out
}

pub(crate) fn under(path: &Path, dir: &Path) -> bool {
    !dir.as_os_str().is_empty() && (path == dir || path.starts_with(dir))
}

fn resolved(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Checks that every dependency named in `dep_file` lies within the target dir, tracked files
/// of the binary closure, or allowed external source roots (sysroot/registry/git).
pub(crate) fn check_deps_inside(
    dep_file: &Path,
    root: &Path,
    target: &Path,
    allowed_roots: &[PathBuf],
    closure: &[Crate],
    tracked: &BTreeSet<String>,
) -> Result<(), LandError> {
    let data = std::fs::read_to_string(dep_file)
        .map_err(|e| LandError::Message(format!("{}: {e}", dep_file.display())))?;
    let canon_root = std::fs::canonicalize(root)
        .map_err(|e| LandError::Message(format!("{}: {e}", root.display())))?;
    let canon_target = resolved(target);
    let canon_allowed: Vec<PathBuf> = allowed_roots.iter().map(|d| resolved(d)).collect();
    let mut outside = Vec::new();
    for dep in dep_paths(&data) {
        let dep_path = Path::new(&dep);
        let actual = match std::fs::canonicalize(dep_path) {
            Ok(p) => p,
            Err(_) => {
                outside.push(format!("{dep} (unreadable)"));
                continue;
            }
        };
        if under(&actual, &canon_target) {
            continue;
        }
        if under(&actual, &canon_root) {
            let rel = actual
                .strip_prefix(&canon_root)
                .unwrap_or(&actual)
                .to_string_lossy()
                .replace('\\', "/");
            let in_closure = closure.iter().any(|c| {
                rel.starts_with(&format!("{}/", c.dir))
                    && !rel.starts_with(&format!("{}/{TESTS_FOLDER}/", c.dir))
            });
            let in_folder = HARNESS_FOLDERS
                .iter()
                .any(|f| rel.starts_with(&format!("{f}/")));
            if !tracked.contains(&rel)
                || (!in_closure && !HARNESS_FILES.contains(&rel.as_str()) && !in_folder)
            {
                outside.push(rel);
            }
            continue;
        }
        if canon_allowed.iter().any(|dir| under(&actual, dir)) {
            continue;
        }
        outside.push(actual.to_string_lossy().into_owned());
    }
    if !outside.is_empty() {
        let name = dep_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("binary")
            .trim_end_matches(".d");
        return Err(LandError::Message(format!(
            "{name} reads sources the binary key does not cover, so the build is not stored: {}",
            outside.join(", ")
        )));
    }
    Ok(())
}
