//! Global CLI options, daemon path defaults, startup context resolution, and injectable IO.

use std::fmt;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde_json::Value;

use crate::output::Format;
use crate::process::CommandRunner;
use crate::role::Role;

/// Global CLI flags parsed on the root command and passed into subcommand handlers.
#[derive(Debug, Clone)]
pub struct GlobalOptions {
    /// Explicit `--config` file path, when supplied.
    pub config_path: Option<PathBuf>,
    /// Explicit `--context` flag value, when supplied.
    pub context_name: Option<String>,
    /// Explicit `--backend` override (`apple` or `firecracker`).
    pub backend: Option<String>,
    /// Raw `-o` / `--output` string.
    pub output: String,
    /// Parsed output format derived from `output` and `quiet`.
    pub format: Format,
    /// `-v` / `--verbose`.
    pub verbose: bool,
    /// `-q` / `--quiet`.
    pub quiet: bool,
    /// `--non-interactive`.
    pub non_interactive: bool,
    /// `--no-color`.
    pub no_color: bool,
    /// Resolved command path (e.g. `"sw machine list"`).
    pub command_path: String,
    /// Effective invoked binary name (`"sw"` or `"somewhere"`).
    pub binary_name: String,
    /// Host vs guest role.
    pub role: Role,
    /// Optional decoupled config JSON snapshot (avoids coupling to `crate::config` internals).
    pub config_json: Option<Value>,
}

impl Default for GlobalOptions {
    fn default() -> Self {
        Self {
            config_path: None,
            context_name: None,
            backend: None,
            output: Format::Table.as_str().to_owned(),
            format: Format::Table,
            verbose: false,
            quiet: false,
            non_interactive: false,
            no_color: false,
            command_path: "sw".to_owned(),
            binary_name: "sw".to_owned(),
            role: Role::Host,
            config_json: None,
        }
    }
}

/// Filesystem paths and context identity used to connect to `swd` and persist client state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonPaths {
    /// Path to `swd`'s Unix domain socket.
    pub socket: PathBuf,
    /// Path to the client's local SQLite state store.
    pub store: PathBuf,
    /// Base client/daemon state directory (`~/.local/state/somewhere`).
    pub state_dir: PathBuf,
    /// Directory for persisted root intents (`<state_dir>/intents`).
    pub intents: PathBuf,
    /// Resolved active context name (`"default"` when none).
    pub context_name: String,
    /// Explicit context override from CLI flag or dependency injection.
    pub explicit_context: Option<String>,
}

impl DaemonPaths {
    /// Resolves daemon paths from environment variables (`SW_SOCKET`, `SW_STORE`,
    /// `SW_STATE_DIR`) and standard XDG/home defaults.
    pub fn from_env() -> Self {
        let state_dir = env_non_empty("SW_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(default_state_dir);
        let socket = env_non_empty("SW_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("sw-api.sock"));
        let store = env_non_empty("SW_STORE")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("client.sqlite"));
        let intents = state_dir.join("intents");
        Self {
            socket,
            store,
            state_dir,
            intents,
            context_name: "default".to_owned(),
            explicit_context: None,
        }
    }

    /// Returns the effective non-empty context name (`"default"` when unset).
    pub fn effective_context(&self) -> &str {
        if let Some(explicit) = self.explicit_context.as_deref() {
            let t = explicit.trim();
            if !t.is_empty() {
                return t;
            }
        }
        let t = self.context_name.trim();
        if t.is_empty() { "default" } else { t }
    }
}

impl Default for DaemonPaths {
    fn default() -> Self {
        Self::from_env()
    }
}

/// Injectable stdin/stdout/stderr handles for CLI command execution and tests.
pub struct CliIo<'a> {
    /// Standard input reader.
    pub stdin: &'a mut dyn Read,
    /// Standard output writer.
    pub stdout: &'a mut dyn Write,
    /// Standard error writer.
    pub stderr: &'a mut dyn Write,
    /// True when `stdin` is connected to an interactive terminal.
    pub interactive_stdin: bool,
}

impl fmt::Debug for CliIo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliIo")
            .field("interactive_stdin", &self.interactive_stdin)
            .finish_non_exhaustive()
    }
}

impl<'a> CliIo<'a> {
    /// Constructs a [`CliIo`] with non-TTY stdin by default.
    pub fn new(
        stdin: &'a mut dyn Read,
        stdout: &'a mut dyn Write,
        stderr: &'a mut dyn Write,
    ) -> Self {
        Self {
            stdin,
            stdout,
            stderr,
            interactive_stdin: false,
        }
    }

    /// Marks whether `stdin` is an interactive terminal.
    pub fn with_interactive_stdin(mut self, interactive: bool) -> Self {
        self.interactive_stdin = interactive;
        self
    }
}

/// Shared execution context passed into every CLI subcommand.
pub struct CliCtx<'a> {
    /// Parsed global CLI options.
    pub opts: GlobalOptions,
    /// Daemon socket, store, state dir, intents dir, and context.
    pub daemon: DaemonPaths,
    /// Injectable process runner (`home(process)`).
    pub runner: Arc<dyn CommandRunner>,
    /// Injectable process streams.
    pub io: CliIo<'a>,
    /// Cooperative cancellation flag wired to SIGINT/SIGTERM.
    pub cancel: Arc<AtomicBool>,
}

impl fmt::Debug for CliCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliCtx")
            .field("opts", &self.opts)
            .field("daemon", &self.daemon)
            .field("runner", &self.runner)
            .field("io", &self.io)
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// Resolves the invoked binary name (`"sw"` or `"somewhere"`), falling back to `fallback`.
pub fn resolve_binary_name(argv0: Option<&str>, fallback: &str) -> String {
    if let Some(raw) = argv0
        && let Some(base) = Path::new(raw).file_name().and_then(|s| s.to_str())
        && matches!(base, "sw" | "somewhere")
    {
        return base.to_owned();
    }
    fallback.to_owned()
}

/// Picks the backend name with precedence: CLI flag > `SOMEWHERE_BACKEND` > config > host OS.
pub fn resolve_backend_name(flag_val: &str, cfg_val: &str, env_val: Option<&str>) -> String {
    for raw in [Some(flag_val), env_val, Some(cfg_val)]
        .into_iter()
        .flatten()
    {
        let norm = raw.trim().to_ascii_lowercase();
        if !norm.is_empty() && norm != "auto" {
            return norm;
        }
    }
    if crate::version::go_os() == "darwin" {
        "apple".to_owned()
    } else {
        "firecracker".to_owned()
    }
}

/// Resolves the active workspace context at `cwd` with strict precedence:
/// 1. `explicit` (`--context`)
/// 2. `env_ctx` (`SOMEWHERE_CONTEXT`)
/// 3. Longest-prefix directory mapping in `config_path` (`contexts.<name>.directory` / `directories`)
/// 4. Persisted `active_file`
/// 5. `default_context` in `config_path`
/// 6. `"default"`
pub fn resolve_context_at_dir(
    explicit: &str,
    env_ctx: Option<&str>,
    cwd: &Path,
    config_path: Option<&Path>,
    active_file: &Path,
) -> String {
    let explicit_trimmed = explicit.trim();
    if !explicit_trimmed.is_empty() {
        return explicit_trimmed.to_owned();
    }
    if let Some(env_val) = env_ctx.map(str::trim).filter(|s| !s.is_empty()) {
        return env_val.to_owned();
    }

    let cfg_doc = config_path.and_then(load_raw_context_config);
    if let Some(doc) = &cfg_doc
        && let Some(matched) = match_context_directory(cwd, doc)
    {
        return matched;
    }

    if let Some(active) = read_active_context_file(active_file) {
        return active;
    }

    if let Some(doc) = &cfg_doc
        && let Some(def) = doc
            .default_context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return def.to_owned();
    }
    "default".to_owned()
}

/// Returns true for valid context names (`^[a-z][a-z0-9-]{0,62}$`).
pub fn is_valid_context_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Default state directory (`~/.local/state/somewhere`).
pub fn default_state_dir() -> PathBuf {
    home_dir().join(".local").join("state").join("somewhere")
}

/// Default config directory (`~/.config/somewhere`).
pub fn default_config_dir() -> PathBuf {
    home_dir().join(".config").join("somewhere")
}

/// Default persisted active-context file (`~/.config/somewhere/active-context`).
pub fn default_active_context_file() -> PathBuf {
    default_config_dir().join("active-context")
}

/// Returns a symlink-resolved, lexically cleaned absolute path where possible.
pub fn canonical_dir(dir: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(dir) {
        return real;
    }
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else if let Ok(cur) = std::env::current_dir() {
        cur.join(dir)
    } else {
        dir.to_path_buf()
    };
    lexical_clean(&abs)
}

fn home_dir() -> PathBuf {
    env_non_empty("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    if raw == "~" {
        return home_dir();
    }
    PathBuf::from(raw)
}

#[derive(Debug, Default)]
struct RawContextDoc {
    default_context: Option<String>,
    mappings: Vec<(String, PathBuf)>,
}

fn load_raw_context_config(path: &Path) -> Option<RawContextDoc> {
    // Try sw_config::load first when valid; fall back to direct JSON/TOML/YAML parsing so
    // `directories` arrays or partial configs with unknown keys still resolve cleanly.
    let mut doc = RawContextDoc::default();
    if let Ok(cfg) = sw_config::load(path) {
        doc.default_context = cfg.default_context;
        for (name, ctx) in cfg.contexts {
            if let Some(dir) = ctx
                .directory
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                doc.mappings.push((name, canonical_dir(&expand_tilde(dir))));
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string(path)
        && let Some(val) = parse_config_value(path, &text)
    {
        if doc.default_context.is_none() {
            doc.default_context = val
                .get("default_context")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        if let Some(contexts) = val.get("contexts").and_then(Value::as_object) {
            for (name, ctx_val) in contexts {
                if let Some(dir) = ctx_val
                    .get("directory")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    doc.mappings
                        .push((name.clone(), canonical_dir(&expand_tilde(dir))));
                }
                if let Some(dirs) = ctx_val.get("directories").and_then(Value::as_array) {
                    for item in dirs {
                        if let Some(dir) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            doc.mappings
                                .push((name.clone(), canonical_dir(&expand_tilde(dir))));
                        }
                    }
                }
            }
        }
    }
    Some(doc)
}

fn parse_config_value(path: &Path, text: &str) -> Option<Value> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("toml") => toml::from_str::<Value>(text).ok(),
        Some("yaml" | "yml") => serde_saphyr::from_str::<Value>(text).ok(),
        Some("json") => serde_json::from_str::<Value>(text).ok(),
        _ => toml::from_str::<Value>(text)
            .ok()
            .or_else(|| serde_saphyr::from_str::<Value>(text).ok()),
    }
}

fn match_context_directory(cwd: &Path, doc: &RawContextDoc) -> Option<String> {
    let target = canonical_dir(cwd);
    let mut best: Option<(usize, &str)> = None;
    for (name, mapped) in &doc.mappings {
        if target.starts_with(mapped) {
            let depth = mapped.components().count();
            match best {
                None => best = Some((depth, name.as_str())),
                Some((best_depth, best_name))
                    if depth > best_depth || (depth == best_depth && name.as_str() < best_name) =>
                {
                    best = Some((depth, name.as_str()));
                }
                Some(_) => {}
            }
        }
    }
    best.map(|(_, name)| name.to_owned())
}

fn read_active_context_file(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_binary_and_backend_names() {
        assert_eq!(
            resolve_binary_name(Some("/usr/local/bin/sw"), "somewhere"),
            "sw"
        );
        assert_eq!(
            resolve_binary_name(Some("/opt/bin/somewhere"), "sw"),
            "somewhere"
        );
        assert_eq!(
            resolve_binary_name(Some("/tmp/custom-cli"), "somewhere"),
            "somewhere"
        );
        assert_eq!(resolve_binary_name(None, "sw"), "sw");

        assert_eq!(
            resolve_backend_name("firecracker", "apple", Some("apple")),
            "firecracker"
        );
        assert_eq!(
            resolve_backend_name("", "apple", Some("firecracker")),
            "firecracker"
        );
        assert_eq!(resolve_backend_name("auto", "apple", None), "apple");
        assert_eq!(
            resolve_backend_name("", "auto", Some("")),
            if crate::version::go_os() == "darwin" {
                "apple"
            } else {
                "firecracker"
            }
        );
    }

    #[test]
    fn resolve_context_at_dir_follows_full_precedence_and_longest_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let work_root = dir.path().join("work");
        let work_sub = work_root.join("nested").join("repo");
        let personal_dir = dir.path().join("personal");
        std::fs::create_dir_all(&work_sub).expect("mkdir work_sub");
        std::fs::create_dir_all(&personal_dir).expect("mkdir personal");

        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
default_context = "fallback"

[contexts.work]
directory = "{}"

[contexts.work-sub]
directories = ["{}"]

[contexts.personal]
directory = "{}"

[contexts.fallback]
"#,
                work_root.display(),
                work_root.join("nested").display(),
                personal_dir.display(),
            ),
        )
        .expect("write config");

        let active_file = dir.path().join("active-context");
        std::fs::write(&active_file, "personal\n").expect("write active");

        // 1. explicit beats everything
        assert_eq!(
            resolve_context_at_dir(
                "override",
                Some("envctx"),
                &work_sub,
                Some(&cfg_path),
                &active_file
            ),
            "override"
        );
        // 2. env beats dir/active/default
        assert_eq!(
            resolve_context_at_dir("", Some("envctx"), &work_sub, Some(&cfg_path), &active_file),
            "envctx"
        );
        // 3. longest directory prefix wins
        assert_eq!(
            resolve_context_at_dir("", None, &work_sub, Some(&cfg_path), &active_file),
            "work-sub"
        );
        assert_eq!(
            resolve_context_at_dir("", None, &work_root, Some(&cfg_path), &active_file),
            "work"
        );
        // 4. active-context file beats default_context
        let other = dir.path().join("other");
        std::fs::create_dir_all(&other).expect("mkdir other");
        assert_eq!(
            resolve_context_at_dir("", None, &other, Some(&cfg_path), &active_file),
            "personal"
        );
        // 5. default_context when active file missing
        let missing_active = dir.path().join("no-active");
        assert_eq!(
            resolve_context_at_dir("", None, &other, Some(&cfg_path), &missing_active),
            "fallback"
        );
        // 6. implicit "default" when neither config nor active file exists
        assert_eq!(
            resolve_context_at_dir("", None, &other, None, &missing_active),
            "default"
        );
    }

    #[test]
    fn context_name_validation() {
        assert!(is_valid_context_name("default"));
        assert!(is_valid_context_name("work-2"));
        assert!(!is_valid_context_name(""));
        assert!(!is_valid_context_name("Work"));
        assert!(!is_valid_context_name("1abc"));
        assert!(!is_valid_context_name("a/b"));
    }
}
