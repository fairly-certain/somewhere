//! `sw sh` command (alias `ssh`): interactive shell or single command inside a running machine.

use clap::{Arg, ArgMatches, Command};
use serde_json::json;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_structured_or, open_daemon, opt_str, resolve_workspace_machine, submit_and_follow_json,
    writeln_out,
};

/// Builds the `sw sh` clap command.
pub fn command() -> Command {
    Command::new("sh")
        .alias("ssh")
        .about("Open an interactive shell inside a running local container/VM or cloud sandbox")
        .arg(Arg::new("target").help("Workspace/machine target name"))
        .arg(
            Arg::new("cwd")
                .long("cwd")
                .help("Working directory inside the workspace"),
        )
        .arg(
            Arg::new("shell")
                .long("shell")
                .help("Explicit shell binary inside the workspace (default: login $SHELL)"),
        )
        .arg(
            Arg::new("command")
                .short('c')
                .long("command")
                .help("Execute a single command string in the workspace login shell"),
        )
        .arg(
            Arg::new("key")
                .long("key")
                .help("Explicit Intent key for machine.exec.v1"),
        )
}

/// Executes `sw sh`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let target_arg = opt_str(matches, "target");
    let cwd = opt_str(matches, "cwd");
    let shell_bin = opt_str(matches, "shell");
    let command_str = opt_str(matches, "command");
    let key = opt_str(matches, "key");

    let client = open_daemon(ctx)?;
    let m = resolve_workspace_machine(&client, target_arg, None)?;
    let m_id = &m.machine;

    let mut argv: Vec<String> = if let Some(cmd_str) = command_str {
        vec![
            shell_bin.unwrap_or("/bin/sh").to_owned(),
            "-lc".to_owned(),
            cmd_str.to_owned(),
        ]
    } else if let Some(sh) = shell_bin {
        vec![sh.to_owned()]
    } else {
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "exec \"${SHELL:-/bin/sh}\" -l".to_owned(),
        ]
    };

    let mut args = serde_json::Value::Object(m.intent_args());
    if let Some(dir) = cwd {
        if dir.starts_with('/') {
            let mut wrapped = vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "cd \"$1\" && shift && exec \"$@\"".to_owned(),
                "--".to_owned(),
                dir.to_owned(),
            ];
            wrapped.extend(argv);
            argv = wrapped;
        } else {
            args["dir"] = json!(dir);
        }
    }
    args["argv"] = json!(argv);
    if ctx.io.interactive_stdin && command_str.is_none() {
        let mut term = json!({ "cols": 80u16, "rows": 24u16 });
        if let Ok(t) = std::env::var("TERM")
            && !t.trim().is_empty()
        {
            term["term"] = json!(t);
        }
        args["terminal"] = term;
    }

    let (op, body) =
        submit_and_follow_json(ctx, &client, sw_names::MACHINE_EXEC_V1, &args, key, false)?;
    let (_, output) = sw_client_cli_core::daemon::exec_result(&body)?;
    let status = output.exit_code.unwrap_or(0);

    let payload = json!({
        "machine": m_id,
        "status": status,
        "stdout": &output.stdout,
        "stderr": &output.stderr,
        "operation": op.id,
    });
    emit_structured_or(ctx, &payload, |ctx| {
        sw_client_cli_core::output::write_exec_streams(&mut ctx.io, &output)?;
        if output.stdout.is_empty() && output.stderr.is_empty() && command_str.is_none() {
            writeln_out(ctx, &format!("Connected to {m_id} (op={})", op.id))?;
        }
        Ok(())
    })?;

    if status != 0 {
        return Err(
            CliError::new("SW_SH_FAILED", format!("shell exited with status {status}"))
                .with_quiet()
                .with_exit_code(status),
        );
    }
    Ok(())
}
