//! Global CLI options, daemon path defaults, startup context resolution, and injectable IO.

use std::fmt;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde_json::Value;

use crate::error::{CliError, CliResult};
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

/// Resolves the active workspace context at `cwd` with the canonical source-aware resolver
/// shared with the daemon. Returns the full binding result (name, source, config).
pub fn resolve_context_binding_at_dir_with_home(
    explicit: &str,
    env_ctx: Option<&str>,
    cwd: &Path,
    config_path: Option<&Path>,
    active_file: &Path,
    home: Option<&Path>,
) -> Result<sw_config::ResolvedContext, sw_config::ConfigError> {
    let explicit = explicit.trim();
    sw_config::resolve_context_from_path(
        (!explicit.is_empty()).then_some(explicit),
        env_ctx,
        Some(cwd),
        home,
        config_path,
        active_file,
    )
}

/// Canonical binding resolver using `HOME` as the project-file walk boundary.
pub fn resolve_context_binding_at_dir(
    explicit: &str,
    env_ctx: Option<&str>,
    cwd: &Path,
    config_path: Option<&Path>,
    active_file: &Path,
) -> Result<sw_config::ResolvedContext, sw_config::ConfigError> {
    let home = env_non_empty("HOME").map(PathBuf::from);
    resolve_context_binding_at_dir_with_home(
        explicit,
        env_ctx,
        cwd,
        config_path,
        active_file,
        home.as_deref(),
    )
}

/// Maps a configuration refusal into the CLI's structured error envelope.
pub fn config_error_to_cli(err: sw_config::ConfigError) -> CliError {
    CliError::new(err.reason, err.message)
}

/// Resolves the active context at `cwd` with the canonical resolver, returning its name.
///
/// Configuration refusals (symlinked bindings, malformed project manifests, invalid or
/// undefined context names) fail closed instead of falling back to `"default"`.
pub fn resolve_context_at_dir(
    explicit: &str,
    env_ctx: Option<&str>,
    cwd: &Path,
    config_path: Option<&Path>,
    active_file: &Path,
) -> CliResult<String> {
    resolve_context_binding_at_dir(explicit, env_ctx, cwd, config_path, active_file)
        .map(|resolved| resolved.name)
        .map_err(config_error_to_cli)
}

/// Resolves the active CLI context and binding source using the CLI config path rules.
pub fn resolve_cli_context(
    explicit: Option<&str>,
    env_ctx: Option<&str>,
    cwd: &Path,
    config_path: Option<&Path>,
    home: Option<&Path>,
) -> Result<sw_config::ResolvedContext, sw_config::ConfigError> {
    let (cfg_path, active_file) = match config_path {
        Some(cfg) => {
            let dir = cfg
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            (
                Some(cfg.to_path_buf()),
                dir.join(sw_config::ACTIVE_CONTEXT_FILE),
            )
        }
        None => {
            let cfg = home.map(|h| {
                let dir = h.join(".config").join("somewhere");
                let toml = dir.join("config.toml");
                if toml.exists() {
                    toml
                } else {
                    let yaml = dir.join("config.yaml");
                    if yaml.exists() { yaml } else { toml }
                }
            });
            let active = cfg
                .as_deref()
                .and_then(Path::parent)
                .map(|d| d.join(sw_config::ACTIVE_CONTEXT_FILE))
                .unwrap_or_else(default_active_context_file);
            (cfg, active)
        }
    };
    resolve_context_binding_at_dir_with_home(
        explicit.unwrap_or(""),
        env_ctx,
        cwd,
        cfg_path.as_deref(),
        &active_file,
        home,
    )
}

/// Returns true for valid context names: a lowercase-starting [`sw_ident::ContextId`]
/// (`[a-z]([a-z0-9-]*[a-z0-9])?`, at most 63 bytes).
pub fn is_valid_context_name(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name.parse::<sw_ident::ContextId>().is_ok()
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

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

[contexts.override]
[contexts.envctx]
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
            )
            .expect("resolve explicit"),
            "override"
        );
        // 2. env beats dir/active/default
        assert_eq!(
            resolve_context_at_dir("", Some("envctx"), &work_sub, Some(&cfg_path), &active_file)
                .expect("resolve env"),
            "envctx"
        );
        // 3. longest directory prefix wins
        assert_eq!(
            resolve_context_at_dir("", None, &work_sub, Some(&cfg_path), &active_file)
                .expect("resolve work-sub"),
            "work-sub"
        );
        assert_eq!(
            resolve_context_at_dir("", None, &work_root, Some(&cfg_path), &active_file)
                .expect("resolve work"),
            "work"
        );
        // 4. active-context file beats default_context
        let other = dir.path().join("other");
        std::fs::create_dir_all(&other).expect("mkdir other");
        assert_eq!(
            resolve_context_at_dir("", None, &other, Some(&cfg_path), &active_file)
                .expect("resolve active"),
            "personal"
        );
        // 5. default_context when active file missing
        let missing_active = dir.path().join("no-active");
        assert_eq!(
            resolve_context_at_dir("", None, &other, Some(&cfg_path), &missing_active)
                .expect("resolve default"),
            "fallback"
        );
        // 6. implicit "default" when neither config nor active file exists
        assert_eq!(
            resolve_context_at_dir("", None, &other, None, &missing_active)
                .expect("resolve implicit"),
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

    #[test]
    fn cli_and_canonical_daemon_resolvers_have_binding_parity() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let project = home.join("work").join("repo");
        let nested = project.join("src");
        let cfg_dir = home.join(".config").join("somewhere");
        std::fs::create_dir_all(&nested).expect("mkdir nested");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
        let cfg_path = cfg_dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
default_context = "fallback"

[contexts.flagctx]
[contexts.envctx]
[contexts.projctx]
[contexts.dirmap]
directories = ["{}"]
[contexts.persisted]
[contexts.fallback]
"#,
                project.display()
            ),
        )
        .expect("write config");
        let active = cfg_dir.join("active-context");
        std::fs::write(&active, "persisted\n").expect("write active");
        let dot_dir = project.join(".somewhere");
        std::fs::create_dir_all(&dot_dir).expect("mkdir .somewhere");
        std::fs::write(dot_dir.join("context"), "projctx\n").expect("write project context");
        let cfg = sw_config::load(&cfg_path).expect("load config");

        let cases = [
            (
                Some("flagctx"),
                Some("envctx"),
                "flagctx",
                sw_config::ContextSource::Flag,
            ),
            (
                None,
                Some("envctx"),
                "envctx",
                sw_config::ContextSource::Env,
            ),
            (None, None, "projctx", sw_config::ContextSource::ProjectFile),
        ];
        for (flag, env, name, source) in cases {
            let cli = resolve_context_binding_at_dir_with_home(
                flag.unwrap_or(""),
                env,
                &nested,
                Some(&cfg_path),
                &active,
                Some(&home),
            )
            .expect("cli resolve");
            let daemon = sw_config::resolve_context_with(
                flag,
                env,
                Some(&nested),
                Some(&home),
                &active,
                &cfg,
            )
            .expect("daemon resolve");
            assert_eq!((cli.name.as_str(), cli.source), (name, source));
            assert_eq!((daemon.name.as_str(), daemon.source), (name, source));
            assert_eq!(cli, daemon);
        }

        // Project file absent -> directory map.
        std::fs::remove_file(dot_dir.join("context")).expect("remove project context");
        let cli = resolve_context_binding_at_dir_with_home(
            "",
            None,
            &nested,
            Some(&cfg_path),
            &active,
            Some(&home),
        )
        .expect("cli directory");
        let daemon =
            sw_config::resolve_context_with(None, None, Some(&nested), Some(&home), &active, &cfg)
                .expect("daemon directory");
        assert_eq!(
            (cli.name.as_str(), cli.source),
            ("dirmap", sw_config::ContextSource::Directory)
        );
        assert_eq!(cli, daemon);

        // Symlink project binding refused by the CLI binding path too.
        #[cfg(unix)]
        {
            let target = root.path().join("target");
            std::fs::write(&target, "persisted\n").expect("write target");
            std::os::unix::fs::symlink(&target, dot_dir.join("context")).expect("symlink");
            let err = resolve_context_binding_at_dir_with_home(
                "",
                None,
                &nested,
                Some(&cfg_path),
                &active,
                Some(&home),
            )
            .expect_err("symlink refused");
            assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED");
        }
    }

    #[test]
    fn resolve_context_at_dir_fails_closed_on_bad_bindings() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let project = home.join("work").join("repo");
        let nested = project.join("src");
        std::fs::create_dir_all(&nested).expect("mkdir nested");
        let cfg_path = home.join("config.toml");
        std::fs::write(&cfg_path, "[contexts.work]\n").expect("write config");
        let active = home.join("active-context");
        let resolve = |cwd: &Path| resolve_context_at_dir("", None, cwd, Some(&cfg_path), &active);

        // Undefined context in project binding.
        let dot_dir = project.join(".somewhere");
        std::fs::create_dir_all(&dot_dir).expect("mkdir .somewhere");
        std::fs::write(dot_dir.join("context"), "missing\n").expect("write context");
        let err = resolve(&nested).expect_err("undefined context refused");
        assert_eq!(err.code, "SW_CONFIG_VALIDATION_FAILED");

        // Invalid context name in project binding.
        std::fs::write(dot_dir.join("context"), "Bad/Name\n").expect("write bad context");
        let err = resolve(&nested).expect_err("invalid context refused");
        assert_eq!(err.code, "SW_CONFIG_VALIDATION_FAILED");

        // Malformed somewhere.toml.
        std::fs::remove_file(dot_dir.join("context")).expect("remove context");
        std::fs::write(project.join("somewhere.toml"), "context = [\n").expect("write malformed");
        let err = resolve(&nested).expect_err("malformed manifest refused");
        assert_eq!(err.code, "SW_CONFIG_VALIDATION_FAILED");
        std::fs::remove_file(project.join("somewhere.toml")).expect("remove malformed");

        #[cfg(unix)]
        {
            // Symlinked .somewhere/context.
            let target = root.path().join("target-context");
            std::fs::write(&target, "work\n").expect("write target");
            std::os::unix::fs::symlink(&target, dot_dir.join("context")).expect("symlink context");
            let err = resolve(&nested).expect_err("symlink context refused");
            assert_eq!(err.code, "SW_CONFIG_VALIDATION_FAILED");
            std::fs::remove_file(dot_dir.join("context")).expect("remove symlink");

            // Symlinked somewhere.toml.
            std::os::unix::fs::symlink(&target, project.join("somewhere.toml"))
                .expect("symlink manifest");
            let err = resolve(&nested).expect_err("symlink manifest refused");
            assert_eq!(err.code, "SW_CONFIG_VALIDATION_FAILED");
            std::fs::remove_file(project.join("somewhere.toml")).expect("remove symlink");

            // Symlinked .somewhere directory.
            let real_dot = root.path().join("real-dot");
            std::fs::create_dir_all(&real_dot).expect("mkdir real dot");
            std::fs::write(real_dot.join("context"), "work\n").expect("write real context");
            std::fs::remove_dir_all(&dot_dir).expect("remove dot dir");
            std::os::unix::fs::symlink(&real_dot, &dot_dir).expect("symlink dot dir");
            let err = resolve(&nested).expect_err("symlink dot dir refused");
            assert_eq!(err.code, "SW_CONFIG_VALIDATION_FAILED");
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]

        #[test]
        fn precedence_property_matches_expected_source(
            use_flag in any::<bool>(),
            use_env in any::<bool>(),
            use_project in any::<bool>(),
            use_dir in any::<bool>(),
            use_active in any::<bool>(),
            use_default in any::<bool>(),
        ) {
            let root = tempfile::tempdir().expect("tempdir");
            let home = root.path().join("home");
            let project = home.join("work").join("repo");
            let nested = project.join("src");
            let cfg_dir = home.join(".config").join("somewhere");
            std::fs::create_dir_all(&nested).expect("mkdir nested");
            std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
            let cfg_path = cfg_dir.join("config.toml");
            let default_line = if use_default { "default_context = \"fallback\"\n" } else { "" };
            let dir_line = if use_dir {
                format!("directories = [\"{}\"]\n", project.display())
            } else {
                String::new()
            };
            let contexts = format!(
                r#"{default_line}
[contexts.flagctx]
[contexts.envctx]
[contexts.projctx]
[contexts.dirmap]
{dir_line}
[contexts.persisted]
[contexts.fallback]
"#,
            );
            std::fs::write(&cfg_path, contexts).expect("write config");
            let active = cfg_dir.join("active-context");
            if use_active {
                std::fs::write(&active, "persisted\n").expect("write active");
            }
            if use_project {
                let dot_dir = project.join(".somewhere");
                std::fs::create_dir_all(&dot_dir).expect("mkdir .somewhere");
                std::fs::write(dot_dir.join("context"), "projctx\n").expect("write project");
            }
            let flag = use_flag.then_some("flagctx");
            let env = use_env.then_some("envctx");
            let expected = if use_flag {
                ("flagctx", sw_config::ContextSource::Flag)
            } else if use_env {
                ("envctx", sw_config::ContextSource::Env)
            } else if use_project {
                ("projctx", sw_config::ContextSource::ProjectFile)
            } else if use_dir {
                ("dirmap", sw_config::ContextSource::Directory)
            } else if use_active {
                ("persisted", sw_config::ContextSource::ActiveFile)
            } else if use_default {
                ("fallback", sw_config::ContextSource::DefaultConfig)
            } else {
                ("default", sw_config::ContextSource::ImplicitDefault)
            };
            let cli = resolve_context_binding_at_dir_with_home(
                flag.unwrap_or(""),
                env,
                &nested,
                Some(&cfg_path),
                &active,
                Some(&home),
            ).expect("cli resolve");
            let cfg = sw_config::load(&cfg_path).expect("load");
            let daemon = sw_config::resolve_context_with(
                flag,
                env,
                Some(&nested),
                Some(&home),
                &active,
                &cfg,
            ).expect("daemon resolve");
            proptest::prop_assert_eq!((cli.name.as_str(), cli.source), expected);
            proptest::prop_assert_eq!(cli, daemon);
        }
    }
}
