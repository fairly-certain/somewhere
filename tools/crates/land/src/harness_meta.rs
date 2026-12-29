//! Workspace metadata parsing, Cargo config extraction, and env filtering for harness keys.

use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::LandError;

/// Relative path to the committed Cargo config.
pub(crate) const CARGO_CONFIG: &str = ".cargo/config.toml";
/// Relative path to the dist-profile Cargo config override.
pub(crate) const DIST_CONFIG: &str = ".cargo/dist.toml";

/// One workspace crate returned by `cargo metadata --no-deps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Crate {
    pub name: String,
    pub dir: String,
    pub deps: Vec<String>,
    pub dev_deps: Vec<String>,
}

/// Parses `cargo metadata --format-version 1 --no-deps` JSON relative to `root`.
pub(crate) fn parse_metadata(root: &Path, data: &[u8]) -> Result<(Vec<Crate>, String), LandError> {
    #[derive(Deserialize)]
    struct Meta {
        target_directory: String,
        packages: Vec<Pkg>,
    }
    #[derive(Deserialize)]
    struct Pkg {
        name: String,
        manifest_path: String,
        #[serde(default)]
        dependencies: Vec<Dep>,
    }
    #[derive(Deserialize)]
    struct Dep {
        name: String,
        kind: Option<String>,
        #[serde(default)]
        path: String,
    }
    let meta: Meta = serde_json::from_slice(data)
        .map_err(|e| LandError::Message(format!("cargo metadata: {e}")))?;
    let mut out = Vec::with_capacity(meta.packages.len());
    for pkg in meta.packages {
        let manifest_dir = Path::new(&pkg.manifest_path)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let rel = manifest_dir
            .strip_prefix(root)
            .unwrap_or(manifest_dir)
            .to_string_lossy()
            .replace('\\', "/");
        let dir = if rel.is_empty() { ".".to_owned() } else { rel };
        let mut deps = Vec::new();
        let mut dev_deps = Vec::new();
        for d in pkg.dependencies {
            if d.path.is_empty() {
                continue;
            }
            if d.kind.as_deref() == Some("dev") {
                dev_deps.push(d.name);
            } else {
                deps.push(d.name);
            }
        }
        out.push(Crate {
            name: pkg.name,
            dir,
            deps,
            dev_deps,
        });
    }
    Ok((out, meta.target_directory))
}

const C_BUILD_VARS: &[&str] = &[
    "CC",
    "CXX",
    "AR",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "CRATE_CC_NO_DEFAULTS",
];

const CACHING_WRAPPERS: &[&str] = &["", "sccache", "kache"];

const IGNORED_TABLES: &[&str] = &[
    "alias",
    "term",
    "net",
    "http",
    "registries",
    "registry",
    "source",
    "cargo-new",
    "credential-alias",
    "doc",
];

const IGNORED_BUILD: &[&str] = &["jobs", "target-dir"];

/// Returns `CARGO_HOME`, else `$HOME/.cargo`, or `None`.
pub(crate) fn cargo_home() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".cargo"))
}

/// Filters environment variables to those that affect cargo build output.
pub(crate) fn key_env(environ: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (name, value) in environ {
        if affects_output(name) || (wrapper_var(name) && !caching_wrapper(value)) {
            out.push(format!("{name}={value}"));
        }
    }
    out.sort();
    out
}

fn wrapper_var(name: &str) -> bool {
    name == "RUSTC_WRAPPER" || name == "CARGO_BUILD_RUSTC_WRAPPER"
}

pub(crate) fn caching_wrapper(value: &str) -> bool {
    let before_comment = value.split('#').next().unwrap_or("");
    let trimmed = before_comment
        .trim()
        .trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return true;
    }
    let base = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed);
    CACHING_WRAPPERS.contains(&base)
}

pub(crate) fn rustc_command() -> String {
    for var in ["RUSTC", "CARGO_BUILD_RUSTC"] {
        if let Ok(val) = std::env::var(var)
            && !val.is_empty()
        {
            return val;
        }
    }
    "rustc".to_owned()
}

fn affects_output(name: &str) -> bool {
    if name.contains("RUSTFLAGS")
        || name.starts_with("CARGO_PROFILE_")
        || name.starts_with("CARGO_ENCODED_")
        || name == "SOURCE_DATE_EPOCH"
        || name.starts_with("AWS_LC_SYS_")
        || name.starts_with("LIBSQLITE3_")
        || name.starts_with("SQLITE_")
        || name.starts_with("RING_")
        || name == "RUSTC"
        || name == "RUSTC_WORKSPACE_WRAPPER"
        || name == "RUSTC_BOOTSTRAP"
        || name.starts_with("CARGO_UNSTABLE_")
        || name == "ICU4X_DATA_DIR"
        || name.starts_with("PKG_CONFIG")
    {
        return true;
    }
    if name.starts_with("CARGO_BUILD_") {
        return !matches!(
            name,
            "CARGO_BUILD_JOBS" | "CARGO_BUILD_TARGET_DIR" | "CARGO_BUILD_RUSTC_WRAPPER"
        );
    }
    if name.starts_with("CARGO_TARGET_") {
        return name != "CARGO_TARGET_DIR";
    }
    let bare = name
        .strip_prefix("TARGET_")
        .or_else(|| name.strip_prefix("HOST_"))
        .unwrap_or(name);
    C_BUILD_VARS
        .iter()
        .any(|v| bare == *v || bare.starts_with(&format!("{v}_")))
}

/// Lists all Cargo config files that apply to a build in `root`.
pub(crate) fn cargo_config_files(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut dir = root.to_path_buf();
    loop {
        dirs.push(dir.join(".cargo"));
        match dir.parent() {
            Some(p) if p != dir => dir = p.to_path_buf(),
            _ => break,
        }
    }
    if let Some(home) = cargo_home()
        && !dirs.contains(&home)
    {
        dirs.push(home);
    }
    let mut files = Vec::new();
    for d in dirs {
        for name in ["config", "config.toml"] {
            let candidate = d.join(name);
            if let Ok(meta) = std::fs::metadata(&candidate)
                && meta.is_file()
            {
                files.push(candidate);
            }
        }
    }
    files
}

/// Extracts output-affecting lines across Cargo config files, collapsing adjacent duplicates.
pub(crate) fn cargo_config(files: &[PathBuf]) -> Result<Vec<String>, LandError> {
    let mut out = Vec::new();
    let mut last: Vec<String> = Vec::new();
    for file in files {
        let data = match std::fs::read_to_string(file) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(LandError::Message(format!("{}: {e}", file.display()))),
        };
        let settings = file_settings(&data)?;
        if settings.is_empty() || settings == last {
            continue;
        }
        out.extend(settings.iter().cloned());
        last = settings;
    }
    Ok(out)
}

/// Extracts output-affecting lines from one Cargo config file's text.
pub(crate) fn file_settings(text: &str) -> Result<Vec<String>, LandError> {
    let mut out = Vec::new();
    let mut table = String::new();
    for raw in text.split('\n') {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let name = line.split(']').next().unwrap_or("");
            table = name.trim_matches(|c| c == '[' || c == ' ').to_owned();
            continue;
        }
        let (raw_key, value) = line.split_once('=').unwrap_or((line, ""));
        let key = raw_key.trim().trim_matches('"');
        let full = if table.is_empty() {
            key.to_owned()
        } else {
            format!("{table}.{key}")
        };
        if full == "build.target" {
            return Err(LandError::Message(
                "a build target is set (CARGO_BUILD_TARGET or [build] target in a Cargo configuration): the harness cache serves only host builds; unset it to run forged-rust".to_owned(),
            ));
        }
        if full == "include" || table == "include" {
            return Err(LandError::Message(
                "a Cargo configuration includes another file (include): the harness key does not read included files, so the harness cache refuses it; remove the include to run forged-rust".to_owned(),
            ));
        }
        if full == "build.rustc-wrapper" && caching_wrapper(value) {
            continue;
        }
        let top = full.split('.').next().unwrap_or(&full);
        if IGNORED_TABLES.contains(&top) {
            continue;
        }
        if let Some(sub) = full.strip_prefix("build.")
            && IGNORED_BUILD.contains(&sub)
        {
            continue;
        }
        if full.starts_with("env.SCCACHE_") || full.starts_with("env.KACHE_") {
            continue;
        }
        out.push(format!("{table}: {line}"));
    }
    Ok(out)
}
