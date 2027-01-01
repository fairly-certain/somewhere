//! `machine ssh`, `ssh-config`, `exec`, `cp`, `url`, `wait`, `open`, `top`, `kill`,
//! `service`, and `component`.

use std::path::{Component, Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::exec_output_of;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::process::CommandSpec;

use crate::helpers::{
    ResolvedMachine, host_arg, key_arg, no_wait_arg, open_daemon, operation_result_value,
    parse_optional_duration, parse_remote_path, render_operation_outcome, resolve_machine,
    submit_intent_cmd, submit_typed_cmd, write_line, write_structured,
};
use crate::machine::{UNKNOWN_MACHINE_USERNAME, lookup_machine_username, resolve_machine_username};

pub(crate) fn ssh_command() -> Command {
    Command::new("ssh")
        .about("Open an interactive SSH session to a machine")
        .arg(Arg::new("machine").required(true))
        .arg(host_arg())
        .arg(Arg::new("command").last(true).num_args(0..))
}

pub(crate) fn ssh_config_command() -> Command {
    Command::new("ssh-config")
        .about("Print (or install) the SSH client configuration that reaches machines by name")
        .arg(Arg::new("write").long("write").action(ArgAction::SetTrue))
}

pub(crate) fn exec_command() -> Command {
    Command::new("exec")
        .arg(host_arg())
        .about("Run a command inside a machine through swd")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("cwd").long("cwd"))
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .help("Timeout in seconds or Go duration (e.g. 30s, 2m)"),
        )
        .arg(key_arg())
        .arg(no_wait_arg())
        .arg(Arg::new("command").last(true).required(true).num_args(1..))
}

pub(crate) fn cp_command() -> Command {
    Command::new("cp")
        .about("Copy a file between this host and a running machine (or between two machines)")
        .arg(Arg::new("source").required(true))
        .arg(Arg::new("destination").required(true))
        .arg(Arg::new("mode").long("mode"))
        .arg(Arg::new("resume").long("resume").action(ArgAction::SetTrue))
        .arg(Arg::new("network-scope").long("network-scope"))
        .arg(host_arg())
        .arg(
            Arg::new("no-network")
                .long("no-network")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .help("Timeout in seconds or Go duration (e.g. 10m)"),
        )
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn url_command() -> Command {
    Command::new("url")
        .about("Resolve a preview URL for a machine")
        .arg(Arg::new("name").required(true))
        .arg(
            Arg::new("port")
                .long("port")
                .value_parser(clap::value_parser!(u16))
                .default_value("30000"),
        )
        .arg(Arg::new("open").long("open").action(ArgAction::SetTrue))
        .arg(Arg::new("token").long("token").action(ArgAction::SetTrue))
        .arg(Arg::new("wait").long("wait"))
        .arg(host_arg())
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn wait_command() -> Command {
    Command::new("wait")
        .about("Wait for a machine HTTP endpoint to respond 2xx/3xx")
        .arg(Arg::new("name").required(true))
        .arg(
            Arg::new("port")
                .long("port")
                .value_parser(clap::value_parser!(u16))
                .default_value("30000"),
        )
        .arg(Arg::new("path").long("path").action(ArgAction::Append))
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .help("Maximum wait in seconds or Go duration (e.g. 2m)"),
        )
        .arg(Arg::new("interval").long("interval").default_value("2s"))
        .arg(host_arg())
}

pub(crate) fn open_command() -> Command {
    Command::new("open")
        .about("Open or copy a machine repository through swd")
        .arg(Arg::new("name").required(true))
        .arg(Arg::new("repository"))
        .arg(Arg::new("editor").long("editor"))
        .arg(Arg::new("action").long("action"))
        .arg(Arg::new("all").long("all").action(ArgAction::SetTrue))
        .arg(Arg::new("plain").long("plain").action(ArgAction::SetTrue))
}

pub(crate) fn top_command() -> Command {
    Command::new("top")
        .about("Show the processes using the most memory inside a machine")
        .arg(Arg::new("machine"))
        .arg(
            Arg::new("limit")
                .long("limit")
                .value_parser(clap::value_parser!(usize))
                .default_value("10"),
        )
        .arg(Arg::new("all").long("all").action(ArgAction::SetTrue))
}

pub(crate) fn kill_command() -> Command {
    Command::new("kill")
        .about("Send SIGTERM (or SIGKILL with --force) to one process inside a machine")
        .arg(Arg::new("machine").required(true))
        .arg(
            Arg::new("pid")
                .required(true)
                .value_parser(clap::value_parser!(u32)),
        )
        .arg(Arg::new("force").long("force").action(ArgAction::SetTrue))
}

pub(crate) fn service_command() -> Command {
    Command::new("service")
        .about("Inspect or control a service inside a machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("action").required(true))
        .arg(Arg::new("component").default_value("all"))
        .arg(
            Arg::new("lines")
                .long("lines")
                .value_parser(clap::value_parser!(usize))
                .default_value("80"),
        )
        .arg(Arg::new("command").last(true).num_args(0..))
}

pub(crate) fn component_command() -> Command {
    Command::new("component")
        .about("Start, stop, or restart a stack component inside a machine")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("action").required(true))
        .arg(Arg::new("component").required(true))
        .arg(Arg::new("command").last(true).num_args(0..))
}

pub(super) fn ssh_destination(m: &ResolvedMachine, manifest_default: Option<&str>) -> String {
    let user = resolve_machine_username(&m.provider, manifest_default);
    if user == UNKNOWN_MACHINE_USERNAME {
        m.address.clone()
    } else {
        format!(
            "{user}@{}",
            if m.address.is_empty() {
                &m.name
            } else {
                &m.address
            }
        )
    }
}

pub(crate) fn cmd_ssh(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let host = sub.get_one::<String>("host").map(String::as_str);
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, host)?;
    let user = lookup_machine_username(&client, &m);
    let dest = ssh_destination(&m, Some(&user));
    let mut spec = CommandSpec::new("ssh").arg(dest);
    if let Some(cmd) = sub.get_many::<String>("command") {
        spec = spec.args(cmd.cloned());
    }
    let code = ctx.runner.run_interactive(&spec)?;
    if code != 0 {
        return Err(CliError::new(
            "SW_SSH_FAILED",
            format!("ssh exited with status {code}"),
        ));
    }
    Ok(())
}

pub(crate) fn cmd_ssh_config(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let write = sub.get_flag("write");
    let backend = ctx.opts.backend.as_deref().unwrap_or("firecracker");
    let payload = json!({
        "backend": backend,
        "needed": backend == "apple",
        "written": false,
        "requested_write": write,
    });
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &payload);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("no SSH configuration is needed for the {backend} backend"),
    )
}

pub(crate) fn cmd_exec(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let argv: Vec<String> = sub
        .get_many::<String>("command")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    let timeout = parse_optional_duration(sub, "timeout")?;
    let m = {
        let client = open_daemon(ctx)?;
        resolve_machine(
            &client,
            target,
            sub.get_one::<String>("host").map(String::as_str),
        )?
    };
    let dir = sub
        .get_one::<String>("cwd")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let timeout_seconds = timeout.map(|dur| dur.as_secs().clamp(1, 86_400));
    let instance = m.instance();
    let args = sw_intent_types::machines::MachineExec {
        machine: m.machine.clone(),
        argv,
        dir,
        timeout_seconds,
        instance,
        ..sw_intent_types::machines::MachineExec::default()
    };
    let op = submit_typed_cmd(
        ctx,
        &args,
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        timeout,
    )?;
    if sub.get_flag("no-wait") {
        return render_operation_outcome(ctx, &op, |ctx, op| {
            write_line(&mut *ctx.io.stdout, &op.id)
        });
    }
    let output = exec_output_of(&op)?;
    render_operation_outcome(ctx, &op, |ctx, _| {
        sw_client_cli_core::output::write_exec_streams(&mut ctx.io, &output)
    })?;
    let status = output.exit_code.unwrap_or(0);
    if status != 0 {
        return Err(CliError::new(
            "SW_EXEC_FAILED",
            format!("command exited with status {status}"),
        )
        .with_exit_code(status)
        .with_quiet());
    }
    Ok(())
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn resolve_local_transfer_path(raw: &str) -> CliResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CliError::new("SW_CP_TARGET_INVALID", "local path must not be empty or contain NUL bytes"));
    }
    let path = Path::new(trimmed);
    let abs = if path.is_absolute() { path.to_path_buf() } else {
        std::env::current_dir()
            .map_err(|e| CliError::new("SW_IO", format!("read current directory: {e}")))?
            .join(path)
    };
    let file = abs.file_name().ok_or_else(|| CliError::new("SW_CP_TARGET_INVALID", format!("local path {raw:?} must name a file")))?;
    let parent = abs.parent().unwrap_or_else(|| Path::new("/"));
    let resolved = std::fs::canonicalize(parent).unwrap_or_else(|_| lexical_normalize(parent));
    Ok(resolved.join(file).to_string_lossy().into_owned())
}

pub(crate) fn cmd_cp(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let src = sub.get_one::<String>("source").map_or("", String::as_str);
    let dst = sub.get_one::<String>("destination").map_or("", String::as_str);
    let (src_m, src_p) = parse_remote_path(src);
    let (dst_m, dst_p) = parse_remote_path(dst);
    let (machine_ref, direction, local_path, remote_path) = match (src_m, dst_m) {
        (None, Some(m)) => (m, "upload", src_p, dst_p),
        (Some(m), None) => (m, "download", dst_p, src_p),
        (None, None) => return Err(CliError::new("SW_CP_TARGET_INVALID", "at least one of <source> or <destination> must be a remote <machine>:<path>")),
        (Some(_), Some(_)) => return Err(CliError::new("SW_CP_UNSUPPORTED", "direct cross-machine transfer via machine.transfer.v1 requires a local staging path")),
    };
    if remote_path.trim().is_empty() || local_path.trim().is_empty() {
        return Err(CliError::new(
            "SW_CP_TARGET_INVALID",
            "both local and remote paths must not be empty",
        ));
    }
    let local_path = resolve_local_transfer_path(local_path)?;
    if sub.get_flag("resume") {
        return Err(CliError::new(
            "SW_CP_RESUME_UNSUPPORTED",
            "--resume is not supported by `sw machine cp` without a transfer ID; use `machine.transfer.resume.v1` with transfer_id, expected_generation, expected_size_bytes, and expected_sha256",
        ));
    }
    let timeout = parse_optional_duration(sub, "timeout")?;
    let m = {
        let client = open_daemon(ctx)?;
        resolve_machine(
            &client,
            machine_ref,
            sub.get_one::<String>("host").map(String::as_str),
        )?
    };
    let mode = if let Some(mode_raw) = sub.get_one::<String>("mode") {
        let parsed = u32::from_str_radix(mode_raw.trim(), 8).map_err(|_| {
            CliError::new(
                "SW_CP_MODE_INVALID",
                format!("--mode {mode_raw:?} must be an octal permission such as 0644 or 0755"),
            )
        })?;
        if parsed > 0o777 {
            return Err(CliError::new(
                "SW_CP_MODE_INVALID",
                format!("--mode {mode_raw:?} must be <= 0777"),
            ));
        }
        Some(parsed)
    } else {
        None
    };
    let network_scope = if sub.get_flag("no-network") {
        Some("local_only".to_owned())
    } else {
        sub.get_one::<String>("network-scope").cloned()
    };
    let args = sw_intent_types::machines::MachineTransfer {
        machine: m.machine.clone(),
        instance: m.instance(),
        direction: direction.to_owned(),
        local_path,
        remote_path: remote_path.to_owned(),
        mode,
        network_scope,
        ..sw_intent_types::machines::MachineTransfer::default()
    };
    let op = submit_typed_cmd(
        ctx,
        &args,
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        timeout,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("copied {src} -> {dst} ({})", op.id),
        )
    })
}

pub(crate) fn cmd_url(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let port = sub.get_one::<u16>("port").copied().unwrap_or(30000);
    let wait = parse_optional_duration(sub, "wait")?;
    let m = {
        let client = open_daemon(ctx)?;
        resolve_machine(
            &client,
            target,
            sub.get_one::<String>("host").map(String::as_str),
        )?
    };
    let mut args = m.intent_args();
    args.insert("port".to_owned(), json!(port));
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_URL_V1,
        &Value::Object(args),
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        wait,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        let res = operation_result_value(op);
        let url = res.get("url").and_then(Value::as_str).unwrap_or("");
        write_line(&mut *ctx.io.stdout, url)
    })
}

pub(crate) fn cmd_wait(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let port = sub.get_one::<u16>("port").copied().unwrap_or(30000);
    let paths: Vec<String> = sub
        .get_many::<String>("path")
        .map(|vals| vals.cloned().collect())
        .filter(|v: &Vec<String>| !v.is_empty())
        .unwrap_or_else(|| vec!["/".to_owned()]);
    for p in &paths {
        if !p.starts_with('/') {
            return Err(CliError::new(
                "SW_WAIT_PATH_INVALID",
                format!("--path {p:?} must start with '/'"),
            ));
        }
    }
    let timeout = parse_optional_duration(sub, "timeout")?;
    let interval = parse_optional_duration(sub, "interval")?;
    let interval_secs = interval.map(|d| d.as_secs().max(1)).unwrap_or(2);
    let timeout_secs = timeout.map(|d| d.as_secs().clamp(1, 86_400)).unwrap_or(120);
    let m = {
        let client = open_daemon(ctx)?;
        resolve_machine(
            &client,
            target,
            sub.get_one::<String>("host").map(String::as_str),
        )?
    };
    let script = r#"port="$1"; timeout_s="$2"; interval_s="$3"; shift 3
deadline=$(( $(date +%s) + timeout_s ))
probe() {
  url="http://127.0.0.1:${port}$1"
  if command -v curl >/dev/null 2>&1; then
    code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "$url" 2>/dev/null || echo 000)
    [ "$code" -ge 200 ] && [ "$code" -lt 400 ]
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T 5 -O /dev/null "$url" 2>/dev/null
  else
    echo "neither curl nor wget is installed in guest" >&2
    exit 127
  fi
}
while :; do
  all_ok=1
  for p in "$@"; do
    if ! probe "$p"; then all_ok=0; break; fi
  done
  [ "$all_ok" = 1 ] && exit 0
  [ "$(date +%s)" -ge "$deadline" ] && exit 1
  sleep "$interval_s"
done
"#;
    let mut argv = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script.to_owned(),
        "sw-wait".to_owned(),
        port.to_string(),
        timeout_secs.to_string(),
        interval_secs.to_string(),
    ];
    argv.extend(paths);
    let args = sw_intent_types::machines::MachineExec {
        machine: m.machine.clone(),
        argv,
        timeout_seconds: Some(timeout_secs),
        instance: m.instance(),
        ..sw_intent_types::machines::MachineExec::default()
    };
    let op = submit_typed_cmd(ctx, &args, None, false, timeout)?;
    let output = exec_output_of(&op)?;
    let status = output.exit_code.unwrap_or(0);
    if status != 0 {
        let stderr = output.stderr;
        let msg = if stderr.trim().is_empty() {
            format!(
                "timed out waiting for HTTP 2xx/3xx on {}:{}",
                m.machine, port
            )
        } else {
            stderr.trim().to_owned()
        };
        return Err(CliError::new("SW_WAIT_TIMEOUT", msg).with_exit_code(status));
    }
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("ready {}:{} ({})", m.machine, port, op.id),
        )
    })
}

pub(crate) fn cmd_open(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    let m = resolve_machine(&client, target, None)?;
    write_line(
        &mut *ctx.io.stdout,
        format!("open {} (host {})", m.machine, m.host),
    )
}

pub(crate) fn cmd_top(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("base");
    let limit = sub.get_one::<usize>("limit").copied().unwrap_or(10);
    let m = {
        let client = open_daemon(ctx)?;
        resolve_machine(&client, target, None)?
    };
    let args = sw_intent_types::machines::MachineExec {
        machine: m.machine.clone(),
        argv: vec![
            "ps".to_owned(),
            "-eo".to_owned(),
            "pid,rss,comm".to_owned(),
            "--sort=-rss".to_owned(),
        ],
        instance: m.instance(),
        ..sw_intent_types::machines::MachineExec::default()
    };
    let op = submit_typed_cmd(ctx, &args, None, false, None)?;
    let output = exec_output_of(&op)?;
    render_operation_outcome(ctx, &op, |ctx, _| {
        for line in output.stdout.lines().take(limit.saturating_add(1)) {
            write_line(&mut *ctx.io.stdout, line)?;
        }
        Ok(())
    })
}

pub(crate) fn cmd_kill(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let target = sub
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let pid = sub.get_one::<u32>("pid").copied().unwrap_or(0);
    let sig = if sub.get_flag("force") {
        "-KILL"
    } else {
        "-TERM"
    };
    let m = {
        let client = open_daemon(ctx)?;
        resolve_machine(&client, target, None)?
    };
    let args = sw_intent_types::machines::MachineExec {
        machine: m.machine.clone(),
        argv: vec!["kill".to_owned(), sig.to_owned(), pid.to_string()],
        instance: m.instance(),
        ..sw_intent_types::machines::MachineExec::default()
    };
    let op = submit_typed_cmd(ctx, &args, None, false, None)?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("sent {sig} to pid {pid} on {} ({})", m.machine, op.id),
        )
    })
}

#[path = "ops_service.rs"]
mod ops_service;
pub(crate) use ops_service::{cmd_component, cmd_service};

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
