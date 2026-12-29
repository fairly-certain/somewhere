//! Atomic locked configuration edits, active-context file helpers, and workspace discovery
//! matching `clients/cli/pkg/config/{write,contexts,discover}.go`.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use super::resolve::parse_document_value;
use super::validate::runtime_machine_id_re;
use super::validate_dynamic::valid_context_name;
use super::writer::{leaves, record_writer};
use crate::error::{CliError, CliResult};
use crate::fs::{flock_exclusive, flock_unlock, open_lock_file, write_atomic};
use crate::output::{Format, encode};

/// Filename holding the persisted active context name under the config dir.
pub const ACTIVE_CONTEXT_FILE: &str = "active-context";

/// Sentinel code for a no-op edit that leaves the file untouched.
pub(super) const CODE_NO_OP: &str = "__SW_CONFIG_EDIT_NOOP";

/// Returns `~/.config/somewhere/config.toml` if present, else existing `config.yaml`,
/// defaulting to `~/.config/somewhere/config.toml`.
pub fn global_path(home: &Path) -> PathBuf {
    let dir = home.join(".config").join("somewhere");
    let config_toml = dir.join("config.toml");
    if config_toml.is_file() {
        return config_toml;
    }
    let config_yaml = dir.join("config.yaml");
    if config_yaml.is_file() {
        return config_yaml;
    }
    config_toml
}

/// Returns Somewhere's host configuration directory (`<home>/.config/somewhere`).
pub fn config_dir(home: &Path) -> PathBuf {
    global_path(home)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(".config").join("somewhere"))
}

/// Returns `<config_dir>/active-context`.
pub fn active_context_path(dir: &Path) -> PathBuf {
    dir.join(ACTIVE_CONTEXT_FILE)
}

/// Reads `<config_dir>/active-context`, returning `Ok(None)` when missing or empty.
pub fn read_active_context(dir: &Path) -> CliResult<Option<String>> {
    let path = active_context_path(dir);
    let data = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::new(
                "SW_CONFIG_VALIDATION_FAILED",
                format!("{}: {e}", path.display()),
            ));
        }
    };
    let trimmed = data.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !valid_context_name(trimmed) {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!(
                "{}: invalid active context name {trimmed:?}",
                path.display()
            ),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Atomically writes `<config_dir>/active-context`.
pub fn write_active_context(dir: &Path, name: &str) -> CliResult<PathBuf> {
    let trimmed = name.trim();
    if !valid_context_name(trimmed) {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("invalid context name {trimmed:?} (must match ^[a-z][a-z0-9-]{{0,62}}$)"),
        ));
    }
    let path = active_context_path(dir);
    write_atomic(&path, format!("{trimmed}\n").as_bytes(), 0o600, 0o700)?;
    Ok(path)
}

/// Removes `<config_dir>/active-context` if it exists.
pub fn clear_active_context(dir: &Path) -> CliResult<()> {
    let path = active_context_path(dir);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("{}: {e}", path.display()),
        )),
    }
}

/// Walks `start_dir` and its ancestors for `somewhere.env.ts`.
pub fn discover_blueprint(start_dir: &Path) -> Option<PathBuf> {
    walk_ancestors(start_dir, "somewhere.env.ts")
}

/// Walks `start_dir` and its ancestors for `somewhere.toml`.
pub fn discover_workspace_config(start_dir: &Path) -> Option<PathBuf> {
    walk_ancestors(start_dir, "somewhere.toml")
}

fn walk_ancestors(start_dir: &Path, name: &str) -> Option<PathBuf> {
    let mut dir = if start_dir.is_file() {
        start_dir.parent()?.to_path_buf()
    } else {
        start_dir.to_path_buf()
    };
    loop {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

pub(super) fn read_bytes_or_empty(path: &Path) -> CliResult<Vec<u8>> {
    match fs::read(path) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(CliError::new(
            "SW_CONFIG_READ_FAILED",
            format!("cannot read configuration {}: {e}", path.display()),
        )),
    }
}

fn encode_config_document(path: &Path, doc: &Value) -> CliResult<Vec<u8>> {
    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if is_toml {
        let text = toml::to_string(doc).map_err(|e| {
            CliError::new(
                "SW_CONFIG_WRITE_FAILED",
                format!("cannot encode configuration {}: {e}", path.display()),
            )
        })?;
        return Ok(text.into_bytes());
    }
    let mut buf = Vec::new();
    encode(&mut buf, Format::Yaml, doc).map_err(|e| {
        CliError::new(
            "SW_CONFIG_WRITE_FAILED",
            format!("cannot encode configuration {}: {e}", path.display()),
        )
    })?;
    Ok(buf)
}

/// Applies `mutate` to the JSON object view of the config file at `path` under an exclusive
/// `flock` on `<path>.lock` (never unlinking the lock file). Detects concurrent external edits
/// and returns `SW_CONFIG_CHANGED` without writing; updates `<path>.writer.json` on success.
pub fn edit<F>(path: &Path, mutate: F) -> CliResult<()>
where
    F: FnOnce(&mut Map<String, Value>) -> CliResult<()>,
{
    let lpath = lock_path(path);
    let lock_file = open_lock_file(&lpath, 0o600, 0o700).map_err(|e| {
        CliError::new(
            "SW_CONFIG_WRITE_FAILED",
            format!("cannot open lock {}: {e}", lpath.display()),
        )
    })?;
    let _ = flock_exclusive(&lock_file, false).map_err(|e| {
        CliError::new(
            "SW_CONFIG_WRITE_FAILED",
            format!("cannot lock {}: {e}", lpath.display()),
        )
    })?;

    let result = (|| {
        let before_bytes = read_bytes_or_empty(path)?;
        let before_text = String::from_utf8(before_bytes.clone()).map_err(|e| {
            CliError::new(
                "SW_CONFIG_INVALID",
                format!("configuration {} is not valid UTF-8: {e}", path.display()),
            )
        })?;
        let mut doc = parse_document_value(path, &before_text)?;
        let previous = leaves(&doc);
        let root = doc.as_object_mut().ok_or_else(|| {
            CliError::new(
                "SW_CONFIG_INVALID",
                format!("configuration {} is not a mapping", path.display()),
            )
        })?;
        mutate(root)?;
        let encoded = encode_config_document(path, &doc)?;
        let current_bytes = read_bytes_or_empty(path)?;
        if current_bytes != before_bytes {
            return Err(CliError::new(
                "SW_CONFIG_CHANGED",
                format!(
                    "configuration {} changed while Somewhere was editing it",
                    path.display()
                ),
            )
            .with_hint("Nothing was written. Retry once the other editor has finished."));
        }
        write_atomic(path, &encoded, 0o600, 0o700).map_err(|e| {
            CliError::new(
                "SW_CONFIG_WRITE_FAILED",
                format!("cannot write configuration {}: {e}", path.display()),
            )
        })?;
        record_writer(path, &previous, &leaves(&doc))
    })();

    let _ = flock_unlock(&lock_file);
    result
}

pub(super) fn ensure_object<'a>(
    root: &'a mut Map<String, Value>,
    key: &str,
) -> &'a mut Map<String, Value> {
    if !matches!(root.get(key), Some(Value::Object(_))) {
        root.insert(key.to_owned(), Value::Object(Map::new()));
    }
    root.get_mut(key)
        .and_then(Value::as_object_mut)
        .unwrap_or_else(|| unreachable!())
}

/// Rewrites `vpn.placement` atomically.
pub fn set_vpn_placement(path: &Path, placement: &str) -> CliResult<()> {
    if !matches!(placement, "remote" | "local" | "native") {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("VPN placement {placement:?} must be remote, local or native"),
        ));
    }
    edit(path, |root| {
        let vpn = ensure_object(root, "vpn");
        vpn.insert("placement".to_owned(), json!(placement));
        Ok(())
    })
}

/// Compares the persisted head of `firecracker.imported_base_generations` and promotes `next`.
pub fn select_imported_base(path: &Path, expected: &str, next: &str) -> CliResult<()> {
    let re = runtime_machine_id_re();
    if !re.is_match(expected) || !re.is_match(next) {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            "base selection requires exact generation IDs",
        ));
    }
    edit(path, |root| {
        let fc = ensure_object(root, "firecracker");
        let current: Vec<String> = fc
            .get("imported_base_generations")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if current.first().map(String::as_str) != Some(expected) {
            return Err(CliError::new(
                "SW_BASE_HEAD_CHANGED",
                "the selected imported base changed; retain the candidate and inspect the current selection",
            ));
        }
        let mut updated = vec![Value::String(next.to_owned())];
        for id in current {
            if id != next {
                updated.push(Value::String(id));
            }
        }
        fc.insert(
            "imported_base_generations".to_owned(),
            Value::Array(updated),
        );
        Ok(())
    })
}
