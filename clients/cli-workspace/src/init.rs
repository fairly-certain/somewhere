//! `sw init` command: stack detection, `somewhere.toml` generation, and coding MCP registration.

use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::{read_regular_bounded, write_atomic};
use sw_client_cli_core::process::look_path;

use crate::helpers::{emit_structured_or, is_forbidden_project_root, opt_str, writeln_out};
pub use crate::init_docker::{
    DetectedRuntime, docker_fallback_sockets_darwin, docker_fallback_sockets_linux,
    parse_docker_host_unix, probe_docker_socket, resolve_docker_runtime,
};

/// Detected repository stack metadata written to `somewhere.toml`.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DetectedStack {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub toolchains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_run: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_run: Option<String>,
}

/// Result payload emitted by `sw init`.
#[derive(Debug, Clone, Serialize)]
pub struct InitResult {
    pub manifest_path: String,
    pub line_count: usize,
    pub stack: DetectedStack,
    pub runtime: DetectedRuntime,
    pub daemon_installed: bool,
    pub daemon_running: bool,
    pub provider_configured: bool,
    pub mcp_registered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_config_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_binary: Option<String>,
}

/// Builds the `sw init` clap command.
pub fn command() -> Command {
    Command::new("init")
        .about("Detect repo stack, write somewhere.toml, pick a zero-privilege local runtime, and register coding MCP")
        .arg(Arg::new("dir").long("dir").default_value(".").help("Project directory to initialize"))
        .arg(Arg::new("force").long("force").action(ArgAction::SetTrue).help("Overwrite an existing somewhere.toml"))
        .arg(Arg::new("mcp").long("mcp").action(ArgAction::SetTrue).help("Register coding MCP server when an agent config directory is present"))
        .arg(Arg::new("no-mcp").long("no-mcp").action(ArgAction::SetTrue).conflicts_with("mcp").help("Skip automatic coding MCP registration"))
        .arg(Arg::new("register-mcp").long("register-mcp").action(ArgAction::SetTrue).help("Always write MCP configuration (defaults to .mcp.json)"))
        .arg(Arg::new("mcp-config").long("mcp-config").help("Explicit JSON file path for coding MCP server registration"))
        .arg(Arg::new("runtime").long("runtime").default_value("auto").help("Preferred zero-privilege local runtime: auto, docker, or apple"))
}

/// Executes `sw init`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let dir = opt_str(matches, "dir").unwrap_or(".");
    let force = matches.get_flag("force");
    let mcp_explicit = matches.get_flag("mcp");
    let no_mcp = matches.get_flag("no-mcp");
    let register_mcp = matches.get_flag("register-mcp");
    let mcp_config = opt_str(matches, "mcp-config");
    let runtime_pref = opt_str(matches, "runtime")
        .unwrap_or("auto")
        .to_ascii_lowercase();

    let abs_dir = sw_client_cli_core::context::canonical_dir(Path::new(dir));
    if is_forbidden_project_root(&abs_dir) {
        return Err(CliError::new(
            "SW_INIT_FORBIDDEN_DIR",
            format!(
                "refusing to initialize somewhere.toml in {}; run inside a project repository directory",
                abs_dir.display()
            ),
        )
        .with_hint("Change into a project directory (`cd <repo>`) and run `init` there."));
    }
    let manifest_path = abs_dir.join("somewhere.toml");
    if !force && manifest_path.exists() {
        return Err(CliError::new(
            "SW_INIT_EXISTS",
            format!(
                "{} already exists; pass --force to overwrite",
                manifest_path.display()
            ),
        ));
    }

    let stack = detect_repo_stack(&abs_dir);
    let content = render_somewhere_toml(&stack);
    write_atomic(&manifest_path, content.as_bytes(), 0o644, 0o755)?;

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let docker_host = std::env::var("DOCKER_HOST").ok();
    let runtime = crate::init_docker::detect_zero_priv_runtime(
        docker_host.as_deref(),
        xdg.as_deref(),
        home.as_deref(),
        &runtime_pref,
    );

    let (daemon_installed, daemon_running, provider_configured) =
        probe_daemon_readiness(ctx, &runtime.kind);

    let mut result = InitResult {
        manifest_path: manifest_path.display().to_string(),
        line_count: content.trim_end_matches('\n').lines().count(),
        stack,
        runtime,
        daemon_installed,
        daemon_running,
        provider_configured,
        mcp_registered: false,
        mcp_config_path: None,
        mcp_binary: None,
    };

    let want_mcp = !no_mcp
        && (register_mcp
            || mcp_config.is_some()
            || mcp_explicit
            || home.as_deref().is_some_and(has_agent_config_dir));
    if want_mcp
        && let Some(cfg_path) = resolve_mcp_config_path(
            &abs_dir,
            home.as_deref(),
            mcp_config,
            register_mcp || mcp_explicit,
        )
    {
        let bin_path = resolve_somewhere_binary();
        register_coding_mcp_config(&cfg_path, &bin_path)?;
        result.mcp_registered = true;
        result.mcp_config_path = Some(cfg_path.display().to_string());
        result.mcp_binary = Some(bin_path);
    }

    let cli_name = ctx.opts.binary_name.clone();
    emit_structured_or(ctx, &result, |ctx| {
        render_init_text(ctx, &cli_name, &result)
    })
}

fn render_init_text(ctx: &mut CliCtx<'_>, cli_name: &str, res: &InitResult) -> CliResult<()> {
    writeln_out(
        ctx,
        &format!("Wrote {} ({} lines)", res.manifest_path, res.line_count),
    )?;
    writeln_out(
        ctx,
        &format!("Runtime: {} ({})", res.runtime.kind, res.runtime.detail),
    )?;
    if res.mcp_registered
        && let (Some(bin), Some(cfg)) = (&res.mcp_binary, &res.mcp_config_path)
    {
        writeln_out(
            ctx,
            &format!("MCP: registered {bin} mcp serve --profile coding in {cfg}"),
        )?;
    }
    if !res.runtime.available && !res.daemon_installed {
        writeln_out(ctx, "Daemon: not installed (swd socket not found)")?;
        writeln_out(
            ctx,
            &format!(
                "Next: start a local runtime, run `{cli_name} daemon install` and `{cli_name} doctor`, then `{cli_name} up`"
            ),
        )?;
    } else if !res.runtime.available {
        writeln_out(
            ctx,
            &format!(
                "Next: start a local runtime and run `{cli_name} doctor`, then `{cli_name} up`"
            ),
        )?;
    } else if !res.daemon_installed {
        writeln_out(ctx, "Daemon: not installed (swd socket not found)")?;
        writeln_out(
            ctx,
            &format!("Next: {cli_name} daemon install && {cli_name} doctor && {cli_name} up"),
        )?;
    } else if !res.daemon_running {
        writeln_out(ctx, "Daemon: installed, not answering")?;
        writeln_out(
            ctx,
            &format!("Next: {cli_name} daemon status | {cli_name} daemon install && {cli_name} up"),
        )?;
    } else if !res.provider_configured {
        writeln_out(
            ctx,
            &format!(
                "Provider: {} is not configured in swd yet",
                res.runtime.kind
            ),
        )?;
        writeln_out(
            ctx,
            &format!(
                "Next: {cli_name} provider add {} (or {cli_name} daemon install && {cli_name} doctor), then {cli_name} up",
                res.runtime.kind
            ),
        )?;
    } else {
        writeln_out(
            ctx,
            &format!("Next: {cli_name} up --plan | {cli_name} up | {cli_name} doctor"),
        )?;
    }
    Ok(())
}

fn probe_daemon_readiness(ctx: &CliCtx<'_>, runtime_kind: &str) -> (bool, bool, bool) {
    if !ctx.daemon.socket.exists() {
        return (false, false, false);
    }
    let Ok(client) = crate::helpers::open_daemon(ctx) else {
        return (true, false, false);
    };
    let fast = client.with_timeout(std::time::Duration::from_millis(500));
    let Ok(rows) = crate::helpers::read_provider_rows(&fast) else {
        return (true, false, false);
    };
    for row in rows {
        if row.get("health").and_then(Value::as_str) != Some("ok") {
            continue;
        }
        let kind = row.get("kind").and_then(Value::as_str).unwrap_or("");
        let inst = row.get("instance").and_then(Value::as_str).unwrap_or("");
        if runtime_kind.is_empty()
            || kind == runtime_kind
            || inst == runtime_kind
            || crate::helpers::is_local_provider_kind(kind)
        {
            return (true, true, true);
        }
    }
    (true, true, false)
}

/// Detects toolchains and default setup/web/test commands for a repository directory.
pub fn detect_repo_stack(dir: &Path) -> DetectedStack {
    let mut stack = DetectedStack::default();
    if dir.join("Cargo.toml").is_file() {
        stack.toolchains.push("rust".to_owned());
        stack.test_run = Some("cargo test".to_owned());
    }
    if dir.join("go.mod").is_file() {
        stack.toolchains.push("go".to_owned());
        if stack.test_run.is_none() {
            stack.test_run = Some("go test ./...".to_owned());
        }
    }
    let pkg_json = dir.join("package.json");
    if pkg_json.is_file() {
        let pm = detect_node_pm(dir);
        stack.toolchains.push("node@22".to_owned());
        if pm != "npm" {
            stack.toolchains.push(pm.to_owned());
        }
        if stack.setup.is_none() {
            stack.setup = Some(match pm {
                "pnpm" => "pnpm install --frozen-lockfile".to_owned(),
                "yarn" => "yarn install --frozen-lockfile".to_owned(),
                "bun" => "bun install --frozen-lockfile".to_owned(),
                _ if dir.join("package-lock.json").is_file() => "npm ci".to_owned(),
                _ => "npm install".to_owned(),
            });
        }
        if let Some(scripts) = read_package_scripts(&pkg_json) {
            if scripts.contains_key("dev") && stack.web_run.is_none() {
                stack.web_run = Some(format!("{pm} run dev"));
                stack.web_port = Some(5173);
            } else if scripts.contains_key("start") && stack.web_run.is_none() {
                stack.web_run = Some(format!("{pm} run start"));
                stack.web_port = Some(3000);
            }
            if scripts.contains_key("test") && stack.test_run.is_none() {
                stack.test_run = Some(format!("{pm} test"));
            }
        }
    }
    if dir.join("pyproject.toml").is_file() {
        stack.toolchains.push("python@3.12".to_owned());
        if stack.setup.is_none() {
            stack.setup = Some(if dir.join("uv.lock").is_file() {
                "uv sync".to_owned()
            } else {
                "pip install -e .".to_owned()
            });
        }
        if stack.test_run.is_none() {
            stack.test_run = Some("pytest".to_owned());
        }
    }
    stack
}

fn detect_node_pm(dir: &Path) -> &'static str {
    if dir.join("pnpm-lock.yaml").is_file() {
        "pnpm"
    } else if dir.join("yarn.lock").is_file() {
        "yarn"
    } else if dir.join("bun.lock").is_file() || dir.join("bun.lockb").is_file() {
        "bun"
    } else {
        "npm"
    }
}

fn read_package_scripts(path: &Path) -> Option<Map<String, Value>> {
    #[cfg(unix)]
    let bytes = read_regular_bounded(path, 2 << 20).ok()?;
    #[cfg(not(unix))]
    let bytes = std::fs::read(path).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.get("scripts").and_then(Value::as_object).cloned()
}

/// Renders a concise `somewhere.toml` manifest from detected stack metadata.
pub fn render_somewhere_toml(stack: &DetectedStack) -> String {
    let mut out = String::from("[workspace]\n");
    if !stack.toolchains.is_empty() {
        let quoted: Vec<String> = stack.toolchains.iter().map(|t| format!("{t:?}")).collect();
        out.push_str(&format!("toolchains = [{}]\n", quoted.join(", ")));
    }
    if let Some(setup) = &stack.setup {
        out.push_str(&format!("setup = {setup:?}\n"));
    }
    if let Some(web_run) = &stack.web_run {
        out.push_str("\n[services.web]\n");
        out.push_str(&format!("run = {web_run:?}\n"));
        if let Some(port) = stack.web_port {
            out.push_str(&format!("port = {port}\n"));
        }
    }
    if let Some(test_run) = &stack.test_run {
        out.push_str("\n[workloads.test]\n");
        out.push_str(&format!("run = {test_run:?}\n"));
        out.push_str("where = \"auto\"\n");
    }
    out
}

fn has_agent_config_dir(home: &Path) -> bool {
    [".claude", ".cursor", ".claude.json"]
        .iter()
        .any(|rel| home.join(rel).exists())
}

fn resolve_mcp_config_path(
    project_dir: &Path,
    home: Option<&Path>,
    explicit: Option<&str>,
    force_default: bool,
) -> Option<PathBuf> {
    if let Some(raw) = explicit.filter(|s| !s.trim().is_empty()) {
        return Some(sw_client_cli_core::context::canonical_dir(Path::new(raw)));
    }
    if let Some(h) = home {
        let claude_json = h.join(".claude.json");
        if claude_json.exists() {
            return Some(claude_json);
        }
        let claude_dir = h.join(".claude");
        if claude_dir.is_dir() {
            return Some(claude_dir.join("mcp.json"));
        }
        let cursor_dir = h.join(".cursor");
        if cursor_dir.is_dir() {
            return Some(cursor_dir.join("mcp.json"));
        }
    }
    force_default.then(|| project_dir.join(".mcp.json"))
}

fn resolve_somewhere_binary() -> String {
    if let Some(p) = look_path("somewhere") {
        return sw_client_cli_core::context::canonical_dir(&p)
            .display()
            .to_string();
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join("somewhere");
            if sibling.exists() {
                return sibling.display().to_string();
            }
        }
        return exe.display().to_string();
    }
    "/usr/local/bin/somewhere".to_owned()
}

fn register_coding_mcp_config(path: &Path, binary_path: &str) -> CliResult<()> {
    let mut doc = if path.exists() {
        #[cfg(unix)]
        let bytes = read_regular_bounded(path, 2 << 20)?;
        #[cfg(not(unix))]
        let bytes = std::fs::read(path).map_err(|e| {
            CliError::new(
                "SW_INIT_MCP_INVALID",
                format!("read {}: {e}", path.display()),
            )
        })?;
        let text = String::from_utf8_lossy(&bytes);
        if text.trim().is_empty() {
            json!({})
        } else {
            serde_json::from_str::<Value>(&text).map_err(|e| {
                CliError::new(
                    "SW_INIT_MCP_INVALID",
                    format!("cannot parse existing MCP config {}: {e}", path.display()),
                )
            })?
        }
    } else {
        json!({})
    };
    let root = doc.as_object_mut().ok_or_else(|| {
        CliError::new(
            "SW_INIT_MCP_INVALID",
            format!("{} must contain a JSON object", path.display()),
        )
    })?;
    if !root.get("mcpServers").is_some_and(Value::is_object) {
        root.insert("mcpServers".to_owned(), json!({}));
    }
    if let Some(servers) = root.get_mut("mcpServers").and_then(Value::as_object_mut) {
        servers.insert(
            "somewhere".to_owned(),
            json!({
                "command": binary_path,
                "args": ["mcp", "serve", "--profile", "coding"]
            }),
        );
    }
    let mut encoded = serde_json::to_vec_pretty(&doc)
        .map_err(|e| CliError::new("SW_INIT_MCP_FAILED", format!("encode MCP config: {e}")))?;
    encoded.push(b'\n');
    write_atomic(path, &encoded, 0o600, 0o700)
}
