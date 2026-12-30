//! Helpers to locate, build, and execute `somewhere` and gate tool binaries.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use sw_tools_core::atomic::write_atomic;
use sw_tools_core::process::{CommandSpec, run_captured_outcome};

use crate::harness::Harness;

/// Environment variable overriding the `somewhere` CLI binary path.
pub const ENV_CLI: &str = "SOMEWHERE_CLI";
/// Environment variable overriding the `sw-testconn` binary path.
pub const ENV_TESTCONN: &str = "SOMEWHERE_TESTCONN";
/// Environment variable overriding the `boundary-drill` binary path.
pub const ENV_BOUNDARY_DRILL: &str = "SOMEWHERE_BOUNDARY_DRILL";
/// Environment variable overriding the `sw-broker` binary path.
pub const ENV_BROKER: &str = "SOMEWHERE_BROKER";
/// Environment variable overriding the `sw-kind-hostile` example binary path.
pub const ENV_HOSTILE_BUNDLE: &str = "SOMEWHERE_HOSTILE_BUNDLE";

const DEFAULT_GATE_CONFIG: &str = "fleet:\n  local_name: gate\n";

/// Captured output and exit state of a CLI or tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub err: Option<String>,
}

impl CliOutput {
    /// Returns `true` when the command exited with code 0 and no harness error occurred.
    pub fn success(&self) -> bool {
        self.exit_code == 0 && self.err.is_none()
    }

    /// Formats stdout and stderr together for failure diagnostics.
    pub fn combined(&self) -> String {
        if self.stderr.is_empty() {
            self.stdout.clone()
        } else if self.stdout.is_empty() {
            self.stderr.clone()
        } else {
            format!("{}\n{}", self.stdout, self.stderr)
        }
    }

    /// Converts a failed invocation into a human-readable error message.
    pub fn err_message(&self) -> Option<String> {
        if let Some(err) = &self.err {
            return Some(err.clone());
        }
        if self.exit_code != 0 {
            let detail = self.stderr.trim();
            if detail.is_empty() {
                return Some(format!("exit status {}", self.exit_code));
            }
            return Some(format!("exit status {}: {detail}", self.exit_code));
        }
        None
    }
}

/// Returns the repository workspace root (`testing/gates/../..`).
pub fn workspace_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map_or_else(|| manifest_dir.to_path_buf(), Path::to_path_buf)
}

/// Returns `CARGO_TARGET_DIR` when set, otherwise `<workspace_root>/target`.
pub fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    workspace_root().join("target")
}

/// Locates a binary via `env_var` or builds it once with `cargo build --locked -p pkg --bin bin`.
pub fn tool_binary(pkg: &str, bin: &str, env_var: &str) -> Result<PathBuf, String> {
    if !env_var.is_empty()
        && let Some(path) = std::env::var_os(env_var)
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    build_cached(pkg, bin, false)
}

/// Locates an example binary via `env_var` or builds it once with
/// `cargo build --locked -p pkg --example example`.
pub fn example_binary(pkg: &str, example: &str, env_var: &str) -> Result<PathBuf, String> {
    if !env_var.is_empty()
        && let Some(path) = std::env::var_os(env_var)
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    build_cached(pkg, example, true)
}

type BinaryCache = Mutex<HashMap<(String, String, bool), Result<PathBuf, String>>>;

fn build_cached(pkg: &str, name: &str, is_example: bool) -> Result<PathBuf, String> {
    static CACHE: OnceLock<BinaryCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (pkg.to_owned(), name.to_owned(), is_example);
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(&key)
    {
        return cached.clone();
    }

    let root = workspace_root();
    let target = target_dir();
    let kind_flag = if is_example { "--example" } else { "--bin" };
    let spec = CommandSpec::new("cargo")
        .args(["build", "--locked", "-p", pkg, kind_flag, name])
        .cwd(&root)
        .env("CARGO_TARGET_DIR", &target);
    let outcome = run_captured_outcome(&spec, None)
        .map_err(|e| format!("build {pkg} {kind_flag} {name}: {e}"))?;
    let result = if !outcome.output.success {
        Err(format!(
            "cargo build -p {pkg} {kind_flag} {name} failed ({}): {}",
            outcome.output.code,
            outcome.output.stderr_trimmed()
        ))
    } else if is_example {
        Ok(target.join("debug").join("examples").join(name))
    } else {
        Ok(target.join("debug").join(name))
    };

    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, result.clone());
    }
    result
}

/// Locates or builds the Rust `somewhere` CLI binary.
pub fn cli_binary() -> Result<PathBuf, String> {
    tool_binary("sw-client-cli", "somewhere", ENV_CLI)
}

/// Locates or builds the `sw-testconn` binary.
pub fn testconn_binary() -> Result<PathBuf, String> {
    tool_binary("sw-testconn", "sw-testconn", ENV_TESTCONN)
}

/// Locates or builds the gate `sw-gate-testconn` binary.
pub fn gate_testconn_binary() -> Result<PathBuf, String> {
    tool_binary("sw-gates", "sw-gate-testconn", ENV_TESTCONN)
}

/// Locates or builds the `boundary-drill` binary.
pub fn drill_binary() -> Result<PathBuf, String> {
    tool_binary("boundary-drill", "boundary-drill", ENV_BOUNDARY_DRILL)
}

/// Locates or builds the `sw-broker` binary.
pub fn broker_binary() -> Result<PathBuf, String> {
    tool_binary("sw-broker", "sw-broker", ENV_BROKER)
}

/// Locates or builds the `sw-kind-hostile` example binary.
pub fn hostile_bundle_binary() -> Result<PathBuf, String> {
    example_binary("sw-sdk", "sw-kind-hostile", ENV_HOSTILE_BUNDLE)
}

/// Builds the environment passed to `somewhere` CLI invocations against a harness socket.
pub fn cli_env(
    home: &Path,
    socket: &Path,
    store: Option<&Path>,
    state_dir: Option<&Path>,
) -> Vec<(String, String)> {
    let mut env = vec![
        ("HOME".to_owned(), home.display().to_string()),
        ("SW_SOCKET".to_owned(), socket.display().to_string()),
        ("PATH".to_owned(), std::env::var("PATH").unwrap_or_default()),
    ];
    if let Some(store) = store {
        env.push(("SW_STORE".to_owned(), store.display().to_string()));
    }
    if let Some(state_dir) = state_dir {
        env.push(("SW_STATE_DIR".to_owned(), state_dir.display().to_string()));
    }
    if let Some(tmp) = std::env::var_os("TMPDIR")
        && !tmp.is_empty()
    {
        env.push(("TMPDIR".to_owned(), tmp.to_string_lossy().into_owned()));
    }
    env
}

/// Writes a minimal `config.yaml` with `fleet.local_name: gate` under `home` when absent.
pub fn ensure_gate_config(home: &Path) -> Result<(), String> {
    let cfg_path = home.join(".config").join("somewhere").join("config.yaml");
    if cfg_path.exists() {
        return Ok(());
    }
    write_atomic(&cfg_path, DEFAULT_GATE_CONFIG.as_bytes(), 0o600, 0o700)
        .map_err(|e| format!("write {}: {e}", cfg_path.display()))
}

/// Executes any executable via `sw_tools_core::process::run_captured_outcome`.
pub fn run_binary(
    bin: &Path,
    cwd: Option<&Path>,
    env: &[(String, String)],
    args: &[&str],
    stdin: Option<&[u8]>,
    timeout: Option<Duration>,
) -> CliOutput {
    let mut spec = CommandSpec::new(bin.display().to_string()).args(args);
    if let Some(dir) = cwd {
        spec = spec.cwd(dir);
    }
    for (k, v) in env {
        spec = spec.env(k, v);
    }
    if let Some(bytes) = stdin {
        spec = spec.stdin(bytes.to_vec());
    }
    if let Some(limit) = timeout {
        spec = spec.timeout(limit);
    }
    run_spec(&spec)
}

fn run_spec(spec: &CommandSpec) -> CliOutput {
    match run_captured_outcome(spec, None) {
        Ok(outcome) => {
            let stdout = String::from_utf8_lossy(&outcome.output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&outcome.output.stderr).into_owned();
            let err = if outcome.timed_out {
                Some(format!("command timed out: {}", spec.display_command()))
            } else if outcome.cancelled {
                Some(format!("command cancelled: {}", spec.display_command()))
            } else if !outcome.output.success {
                let detail = stderr.trim();
                if detail.is_empty() {
                    Some(format!("exit status {}", outcome.output.code))
                } else {
                    Some(format!("exit status {}: {detail}", outcome.output.code))
                }
            } else {
                None
            };
            CliOutput {
                stdout,
                stderr,
                exit_code: outcome.output.code,
                err,
            }
        }
        Err(e) => CliOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: -1,
            err: Some(e.to_string()),
        },
    }
}

/// Executes the Rust `somewhere` CLI binary against `h` with intents under `intents_or_state`.
/// Mirrors Go's `forgeCLIRun` helper.
pub fn run_cli(h: &Harness, intents_or_state: &Path, args: &[&str]) -> CliOutput {
    let bin = match cli_binary() {
        Ok(p) => p,
        Err(e) => {
            return CliOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: -1,
                err: Some(e),
            };
        }
    };
    if let Err(e) = ensure_gate_config(&h.home) {
        return CliOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: -1,
            err: Some(e),
        };
    }
    let state_dir = if intents_or_state.file_name().is_some_and(|n| n == "intents") {
        intents_or_state.parent().unwrap_or(intents_or_state)
    } else {
        intents_or_state
    };
    let env = cli_env(&h.home, &h.socket, None, Some(state_dir));
    let mut spec = CommandSpec::new(bin.display().to_string())
        .env_clear()
        .args(["--context", "default"])
        .args(args);
    for (k, v) in env {
        spec = spec.env(k, v);
    }
    run_spec(&spec)
}

/// Executes the Rust `somewhere` CLI binary against an arbitrary `(home, socket)` pair with
/// extra environment variables and `--context default`.
pub fn run_cli_with_env(
    home: &Path,
    socket: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> CliOutput {
    let bin = match cli_binary() {
        Ok(p) => p,
        Err(e) => {
            return CliOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: -1,
                err: Some(e),
            };
        }
    };
    if let Err(e) = ensure_gate_config(home) {
        return CliOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: -1,
            err: Some(e),
        };
    }
    let mut spec = CommandSpec::new(bin.display().to_string())
        .env_clear()
        .args(["--context", "default"])
        .args(args);
    for (k, v) in cli_env(home, socket, None, None) {
        spec = spec.env(k, v);
    }
    for (k, v) in extra_env {
        spec = spec.env(*k, *v);
    }
    run_spec(&spec)
}
