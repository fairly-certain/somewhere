//! Persistent worktree-to-sandbox state, hash manifest, and Git context helpers for `sw dev`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;

use crate::fs_sync::format_hex;
use crate::helpers::is_safe_rel_path;

/// Per-worktree binding state file written inside `.git/`.
pub const DEV_STATE_FILE_NAME: &str = "sw-remote-dev.env";
/// Per-worktree synced-file hash manifest written inside `.git/`.
pub const DEV_HASH_MANIFEST_FILE_NAME: &str = "sw-remote-dev-hashes.json";
/// Current schema version for [`DevHashManifest`].
pub const DEV_HASH_MANIFEST_VERSION: u32 = 1;
/// Default provider instance when none is configured or discovered.
pub const DEV_DEFAULT_PROVIDER: &str = "boat-dev";

/// Synced manifest entry kind for a regular file.
pub const DEV_SYNCED_KIND_FILE: &str = "file";
/// Synced manifest entry kind for a symlink.
pub const DEV_SYNCED_KIND_SYMLINK: &str = "symlink";
/// Synced manifest entry kind for a deleted tracked path.
pub const DEV_SYNCED_KIND_DELETED: &str = "deleted";
/// Synced manifest entry kind for an in-flight mutation.
pub const DEV_SYNCED_KIND_UNKNOWN: &str = "unknown";

/// Maximum paths passed in one batched guest prepare/delete exec call.
pub const DEV_DELETE_BATCH_MAX_ARGS: usize = 200;
/// Maximum cumulative path bytes passed in one batched guest prepare/delete exec call.
pub const DEV_DELETE_BATCH_MAX_BYTES: usize = 16 * 1024;

/// Persisted binding between a local Git worktree and a remote dev sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevState {
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub repo_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_sha: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub worktree_path: String,
}

/// Content fingerprint for a single synced path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevSyncedFile {
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mode: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub link: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Versioned synced-file hash manifest stored per worktree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevHashManifest {
    pub version: u32,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub repo_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_sha: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_full: bool,
    #[serde(default)]
    pub files: BTreeMap<String, DevSyncedFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tracked_dirty: Vec<String>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Resolved Git repository metadata for the current worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitContext {
    pub repo_root: PathBuf,
    pub git_dir: PathBuf,
    pub head_sha: String,
}

/// Returns `<git_dir>/sw-remote-dev.env`.
pub fn dev_state_path(git_dir: &Path) -> PathBuf {
    git_dir.join(DEV_STATE_FILE_NAME)
}

/// Returns `<git_dir>/sw-remote-dev-hashes.json`.
pub fn dev_hash_manifest_path(git_dir: &Path) -> PathBuf {
    git_dir.join(DEV_HASH_MANIFEST_FILE_NAME)
}

/// Resolves the current worktree's top-level root, git dir, and HEAD commit SHA.
pub fn resolve_git_context(ctx: &CliCtx<'_>) -> CliResult<GitContext> {
    let spec = CommandSpec::new("git").args(["rev-parse", "--show-toplevel", "--git-dir", "HEAD"]);
    let out = ctx.runner.run(&spec).map_err(|e| {
        CliError::new(
            "SW_DEV_NOT_GIT",
            format!("not inside a Git repository: {e}"),
        )
    })?;
    if !out.success {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr.trim();
        let detail = if msg.is_empty() {
            "not inside a Git repository".to_owned()
        } else {
            format!("not inside a Git repository: {msg}")
        };
        return Err(CliError::new("SW_DEV_NOT_GIT", detail));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.trim().lines().collect();
    if lines.len() < 3 {
        return Err(CliError::new(
            "SW_DEV_NOT_GIT",
            "unexpected git rev-parse output",
        ));
    }
    let repo_root = PathBuf::from(lines[0].trim());
    let raw_git_dir = PathBuf::from(lines[1].trim());
    let git_dir = if raw_git_dir.is_absolute() {
        raw_git_dir
    } else {
        repo_root.join(raw_git_dir)
    };
    let head_sha = lines[2].trim().to_owned();
    Ok(GitContext {
        repo_root,
        git_dir,
        head_sha,
    })
}

/// Loads `sw-remote-dev.env` (or JSON state file). Missing or empty files return unbound.
pub fn load_dev_state(path: &Path) -> CliResult<(DevState, bool)> {
    match fs::read(path) {
        Ok(data) => parse_dev_state_bytes(path, &data),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((DevState::default(), false)),
        Err(e) => Err(CliError::new(
            "SW_DEV_STATE_INVALID",
            format!("read {}: {e}", path.display()),
        )),
    }
}

/// Parses either shell-quoted `.env` or JSON dev state bytes.
pub fn parse_dev_state_bytes(path: &Path, data: &[u8]) -> CliResult<(DevState, bool)> {
    let text = std::str::from_utf8(data).map_err(|e| {
        CliError::new(
            "SW_DEV_STATE_INVALID",
            format!("invalid utf-8 in {}: {e}", path.display()),
        )
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok((DevState::default(), false));
    }
    if trimmed.starts_with('{') {
        let st: DevState = serde_json::from_str(trimmed).map_err(|e| {
            CliError::new(
                "SW_DEV_STATE_INVALID",
                format!("invalid JSON state in {}: {e}", path.display()),
            )
        })?;
        let bound = !st.target.trim().is_empty();
        return Ok((st, bound));
    }
    let mut st = DevState::default();
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(CliError::new(
                "SW_DEV_STATE_INVALID",
                format!("invalid state line in {}", path.display()),
            ));
        };
        let key = raw_key.trim();
        let val = unquote_env_state_value(raw_val.trim());
        match key {
            "REMOTE_DEV_TARGET" => st.target = val.to_owned(),
            "REMOTE_DEV_REPO_DIR" => st.repo_dir = val.to_owned(),
            "REMOTE_DEV_BASE_SHA" => st.base_sha = val.to_owned(),
            "WORKTREE_PATH" => st.worktree_path = val.to_owned(),
            other => {
                return Err(CliError::new(
                    "SW_DEV_STATE_INVALID",
                    format!("unknown state key {other:?} in {}", path.display()),
                ));
            }
        }
    }
    let bound = !st.target.trim().is_empty();
    Ok((st, bound))
}

fn unquote_env_state_value(raw: &str) -> &str {
    if raw.len() >= 2 {
        let bytes = raw.as_bytes();
        if (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
            || (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
        {
            return &raw[1..raw.len() - 1];
        }
    }
    raw
}

/// Validates a single `.env` state value against shell metacharacters and line breaks.
pub fn validate_dev_env_value(key: &str, val: &str) -> CliResult<()> {
    if val
        .chars()
        .any(|c| matches!(c, '\'' | '$' | '`' | '\\' | '\r' | '\n'))
    {
        return Err(CliError::new(
            "SW_DEV_STATE_INVALID",
            format!("state value {key} contains forbidden shell characters"),
        ));
    }
    Ok(())
}

/// Writes `sw-remote-dev.env` atomically with mode `0600` (parent dir `0700`).
pub fn save_dev_state(path: &Path, st: &DevState) -> CliResult<()> {
    for (k, v) in [
        ("REMOTE_DEV_TARGET", st.target.as_str()),
        ("REMOTE_DEV_REPO_DIR", st.repo_dir.as_str()),
        ("REMOTE_DEV_BASE_SHA", st.base_sha.as_str()),
        ("WORKTREE_PATH", st.worktree_path.as_str()),
    ] {
        validate_dev_env_value(k, v)?;
    }
    let content = format!(
        "REMOTE_DEV_TARGET='{}'\nREMOTE_DEV_REPO_DIR='{}'\nREMOTE_DEV_BASE_SHA='{}'\nWORKTREE_PATH='{}'\n",
        st.target, st.repo_dir, st.base_sha, st.worktree_path
    );
    sw_client_cli_core::fs::write_atomic(path, content.as_bytes(), 0o600, 0o700)
}

/// Loads `sw-remote-dev-hashes.json`, returning `None` if absent, corrupt, or incompatible.
pub fn load_dev_hash_manifest(path: &Path) -> Option<DevHashManifest> {
    let data = fs::read(path).ok()?;
    let m: DevHashManifest = serde_json::from_slice(&data).ok()?;
    if m.version != DEV_HASH_MANIFEST_VERSION
        || m.target.trim().is_empty()
        || m.repo_dir.trim().is_empty()
    {
        return None;
    }
    Some(m)
}

/// Writes `sw-remote-dev-hashes.json` atomically with mode `0600` (parent dir `0700`).
pub fn save_dev_hash_manifest(path: &Path, manifest: &mut DevHashManifest) -> CliResult<()> {
    manifest.version = DEV_HASH_MANIFEST_VERSION;
    if !manifest.tracked_dirty.is_empty() {
        manifest.tracked_dirty.sort();
        manifest.tracked_dirty.dedup();
    }
    let mut data = serde_json::to_vec(manifest).map_err(|e| {
        CliError::new(
            "SW_DEV_STATE_INVALID",
            format!("marshal dev hash manifest: {e}"),
        )
    })?;
    data.push(b'\n');
    sw_client_cli_core::fs::write_atomic(path, &data, 0o600, 0o700)
}

/// Reports whether every proper ancestor directory of `rel` inside `repo_root` is a real directory.
pub fn has_real_dir_ancestors(repo_root: &Path, rel: &str) -> CliResult<bool> {
    let mut cur = repo_root.to_path_buf();
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Ok(false);
                }
            }
            Err(e) if is_path_missing_err(&e) => return Ok(false),
            Err(e) => {
                return Err(CliError::new(
                    "SW_DEV_SYNC_FAILED",
                    format!("lstat ancestor {}: {e}", cur.display()),
                ));
            }
        }
    }
    Ok(true)
}

/// Returns true when an I/O error represents a missing path or non-directory component.
pub fn is_path_missing_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound || err.kind() == io::ErrorKind::NotADirectory
}

/// Hashes a single regular file or symlink beneath `repo_root` without following symlinks.
pub fn hash_dev_sync_entry(repo_root: &Path, rel: &str) -> CliResult<Option<DevSyncedFile>> {
    if !is_safe_rel_path(rel) {
        return Err(CliError::new(
            "SW_DEV_SYNC_FAILED",
            format!("unsafe relative sync path {rel:?}"),
        ));
    }
    if !has_real_dir_ancestors(repo_root, rel)? {
        return Ok(None);
    }
    let full = repo_root.join(rel);
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if is_path_missing_err(&e) => return Ok(None),
        Err(e) => {
            return Err(CliError::new(
                "SW_DEV_SYNC_FAILED",
                format!("lstat {rel}: {e}"),
            ));
        }
    };
    if meta.is_dir() {
        return Ok(None);
    }
    if meta.file_type().is_symlink() {
        let target = match fs::read_link(&full) {
            Ok(t) => t,
            Err(e) if is_path_missing_err(&e) => return Ok(None),
            Err(e) => {
                return Err(CliError::new(
                    "SW_DEV_SYNC_FAILED",
                    format!("readlink {rel}: {e}"),
                ));
            }
        };
        return Ok(Some(DevSyncedFile {
            kind: DEV_SYNCED_KIND_SYMLINK.to_owned(),
            mode: 0,
            sha256: String::new(),
            link: target.to_string_lossy().into_owned(),
        }));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    let mut file = match fs::File::open(&full) {
        Ok(f) => f,
        Err(e) if is_path_missing_err(&e) => return Ok(None),
        Err(e) => {
            return Err(CliError::new(
                "SW_DEV_SYNC_FAILED",
                format!("open {rel}: {e}"),
            ));
        }
    };
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| CliError::new("SW_DEV_SYNC_FAILED", format!("hash {rel}: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o777
    };
    #[cfg(not(unix))]
    let mode = 0u32;

    Ok(Some(DevSyncedFile {
        kind: DEV_SYNCED_KIND_FILE.to_owned(),
        mode,
        sha256: format_hex(&hasher.finalize()),
        link: String::new(),
    }))
}

fn sanitize_slug(raw: &str, fallback: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' {
            out.push(ch);
            prev_dash = ch == '-';
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    if trimmed.len() > max_len {
        let cut = trimmed[..max_len].trim_end_matches('-');
        if cut.is_empty() {
            return fallback.to_owned();
        }
        return cut.to_owned();
    }
    trimmed.to_owned()
}

/// Derives the default sandbox machine name (`rdev-<slug>`) for a worktree root.
pub fn default_dev_machine_name(repo_root: &Path) -> String {
    let base = repo_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("worktree");
    format!("rdev-{}", sanitize_slug(base, "worktree", 28))
}

/// Derives the default guest checkout directory (`~/workspace/<slug>`) for a worktree root.
pub fn default_dev_repo_dir(repo_root: &Path) -> String {
    let base = repo_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo");
    format!("~/workspace/{}", sanitize_slug(base, "repo", 64))
}

/// Default sliding lease TTL for `sw dev up` sandboxes (two hours).
pub const DEV_DEFAULT_TTL_SECS: u64 = 2 * 60 * 60;

/// Parses a `--ttl` duration (`0` disables) into the machine lease seconds.
pub fn parse_dev_ttl(raw: &str) -> CliResult<Option<u64>> {
    if raw.trim() == "0" {
        return Ok(None);
    }
    let dur = sw_client_cli_core::shorthand::parse_go_duration(raw).map_err(|e| {
        CliError::new(
            "SW_MACHINE_TTL_INVALID",
            format!("invalid --ttl {raw:?}: {e}"),
        )
    })?;
    let secs = dur.as_secs();
    if secs == 0 {
        return Ok(None);
    }
    if !(60..=30 * 24 * 3600).contains(&secs) {
        return Err(CliError::new(
            "SW_MACHINE_TTL_INVALID",
            "--ttl must be between 1m and 720h (or 0 to disable)",
        ));
    }
    Ok(Some(secs))
}

fn short_hex(hasher: Sha256, bytes: usize) -> String {
    let hex = format_hex(&hasher.finalize());
    hex[..bytes.min(hex.len())].to_owned()
}

fn hash_text(parts: &[&str]) -> String {
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    short_hex(hasher, 8)
}

/// Hashes the repository's toolchain markers and lockfiles into a stable short fingerprint.
pub fn toolchain_fingerprint(repo_root: &Path) -> String {
    let stack = crate::init::detect_repo_stack(repo_root);
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut update = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    update(stack.toolchains.join(",").as_bytes());
    for rel in [
        "somewhere.toml",
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain",
        "rust-toolchain.toml",
        "go.mod",
        "go.sum",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        ".tool-versions",
        ".nvmrc",
        ".python-version",
    ] {
        let path = repo_root.join(rel);
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        update(rel.as_bytes());
        update(&bytes);
    }
    short_hex(hasher, 8)
}

fn common_git_dir(git_dir: &Path) -> PathBuf {
    let mut cur = git_dir;
    while let Some(parent) = cur.parent() {
        if cur.file_name().is_some_and(|n| n == "worktrees")
            && parent.file_name().is_some_and(|n| n == ".git")
        {
            return parent.to_path_buf();
        }
        cur = parent;
    }
    git_dir.to_path_buf()
}

/// Derives a repo + toolchain fingerprint machine name so worktrees of one repo reuse a
/// single warm sandbox until the toolchain changes.
pub fn default_dev_machine_name_for(
    repo_root: &Path,
    git_dir: &Path,
    toolchain_fp: &str,
) -> String {
    let common = common_git_dir(git_dir);
    let main_root = common
        .parent()
        .filter(|_| common.file_name().is_some_and(|n| n == ".git"))
        .unwrap_or(repo_root);
    let base = main_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo");
    let slug = sanitize_slug(base, "repo", 20);
    let repo_hash = hash_text(&[common.to_string_lossy().as_ref()]);
    let fp: String = toolchain_fp
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let fp = if fp.is_empty() {
        "00000000".to_owned()
    } else {
        fp
    };
    format!("rdev-{slug}-{repo_hash}-{fp}")
}

/// Derives a worktree-unique guest checkout directory under `~/workspace/`.
pub fn worktree_dev_repo_dir(repo_root: &Path) -> String {
    let base = repo_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo");
    let slug = sanitize_slug(base, "repo", 40);
    let hash = hash_text(&[repo_root.to_string_lossy().as_ref()]);
    format!("~/workspace/{slug}-{hash}")
}

/// Single-quotes a string for POSIX `sh`/`bash`.
pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Quotes a remote POSIX path while expanding a leading `~` or `~/` via `"$HOME"`.
pub fn shell_quote_remote_path(p: &str) -> String {
    if p == "~" {
        return "\"$HOME\"".to_owned();
    }
    if let Some(rest) = p.strip_prefix("~/") {
        if rest.is_empty() {
            return "\"$HOME\"".to_owned();
        }
        return format!("\"$HOME/\"{}", shell_quote(rest));
    }
    shell_quote(p)
}

/// Splits `<provider>/<machine>` into `(provider, machine)`.
pub fn split_target_provider(target: &str) -> (&str, &str) {
    let trimmed = target.trim();
    match trimmed.split_once('/') {
        Some((p, m)) => (p.trim(), m.trim()),
        None => ("", trimmed),
    }
}

/// Returns true for sandbox names owned by `sw dev` / `sw offload` lifecycle management.
pub fn is_dev_sandbox_name(name: &str) -> bool {
    let (_, bare) = split_target_provider(name);
    bare.starts_with("rdev-")
        || bare.starts_with("fdev-")
        || bare.starts_with("forge-dev-snap-")
        || bare.starts_with("offload-")
}

/// Validates and trims trailing slashes from a guest sync directory path.
pub fn normalize_fs_sync_guest_dir(raw: &str) -> CliResult<String> {
    if raw.chars().any(|c| (c as u32) < 0x20 || c == '\x7f') {
        return Err(CliError::new(
            "SW_FS_SYNC_INVALID",
            format!("invalid guest dir {raw:?}: control characters are not allowed"),
        ));
    }
    if raw.trim().is_empty() {
        return Err(CliError::new(
            "SW_FS_SYNC_INVALID",
            "guest dir must not be empty",
        ));
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}
