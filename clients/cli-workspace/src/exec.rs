//! `sw exec` command (hidden legacy alias): run a command or script inside a running machine.

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, parse_timeout_arg,
    submit_and_follow_json, writeln_out,
};

/// Builds the hidden `sw exec` clap command.
pub fn command() -> Command {
    Command::new("exec")
        .hide(true)
        .about("Run a command inside a running machine through swd")
        .arg(Arg::new("machine").required(true))
        .arg(Arg::new("repo").long("repo"))
        .arg(Arg::new("cwd").long("cwd"))
        .arg(
            Arg::new("tty")
                .short('t')
                .long("tty")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("clean-env")
                .long("clean-env")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("script").long("script"))
        .arg(Arg::new("stdin").long("stdin").default_value("auto"))
        .arg(
            Arg::new("tail")
                .long("tail")
                .value_parser(clap::value_parser!(usize)),
        )
        .arg(Arg::new("log-file").long("log-file"))
        .arg(
            Arg::new("max-bytes")
                .long("max-bytes")
                .value_parser(clap::value_parser!(usize)),
        )
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .help("Timeout (integer seconds or Go duration)"),
        )
        .arg(Arg::new("key").long("key"))
        .arg(Arg::new("result-file").long("result-file"))
        .arg(Arg::new("argv").last(true).num_args(0..))
}

/// Executes `sw exec`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let repo = opt_str(matches, "repo");
    let cwd = opt_str(matches, "cwd");
    if repo.is_some() && cwd.is_some() {
        return Err(CliError::new(
            "SW_EXEC_TARGET_INVALID",
            "--repo and --cwd cannot be used together",
        ));
    }
    let tty = matches.get_flag("tty");
    if tty && ctx.opts.format.is_structured() {
        return Err(CliError::new(
            "SW_EXEC_OUTPUT_INVALID",
            "-t/--tty cannot be combined with structured JSON or YAML output",
        ));
    }
    let script_path = opt_str(matches, "script");
    let mut argv: Vec<String> = matches
        .get_many::<String>("argv")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    if script_path.is_none() && argv.is_empty() {
        return Err(CliError::new(
            "SW_EXEC_COMMAND_REQUIRED",
            "a command is required after -- (or pass --script <local-path>)",
        ));
    }

    let mut args = json!({
        "machine": machine,
    });
    if let Some(script) = script_path {
        let body = std::fs::read_to_string(script).map_err(|e| {
            CliError::new("SW_EXEC_SCRIPT_UNREADABLE", format!("read {script}: {e}"))
        })?;
        argv = vec!["/bin/sh".to_owned(), "-s".to_owned()];
        args["stdin"] = json!(body);
    } else if matches!(opt_str(matches, "stdin"), Some("pipe") | Some("always"))
        || (matches!(opt_str(matches, "stdin"), None | Some("auto"))
            && !tty
            && !ctx.io.interactive_stdin)
    {
        let mut buf = String::new();
        if ctx.io.stdin.read_to_string(&mut buf).is_ok() && !buf.is_empty() {
            args["stdin"] = json!(buf);
        }
    }
    if matches.get_flag("clean-env") {
        let mut wrapped = vec![
            "env".to_owned(),
            "-i".to_owned(),
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        ];
        wrapped.extend(argv);
        argv = wrapped;
    }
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
    } else if let Some(r) = repo {
        args["dir"] = json!(format!("stack/{r}"));
    }
    args["argv"] = json!(argv);
    if tty {
        let mut term = json!({ "cols": 80u16, "rows": 24u16 });
        if let Ok(t) = std::env::var("TERM")
            && !t.trim().is_empty()
        {
            term["term"] = json!(t);
        }
        args["terminal"] = term;
    }

    if let Some(raw_t) = opt_str(matches, "timeout") {
        let dur = parse_timeout_arg(raw_t)?;
        args["timeout_seconds"] = json!(dur.as_secs().max(1));
    }

    let key = opt_str(matches, "key");
    let client = open_daemon(ctx)?;
    let (op, _) =
        submit_and_follow_json(ctx, &client, sw_names::MACHINE_EXEC_V1, &args, key, false)?;
    let result = extract_op_result(&op);
    let status = result
        .get("status")
        .or_else(|| result.get("exit_code"))
        .and_then(Value::as_i64)
        .unwrap_or(0) as i32;
    let stdout = result.get("stdout").and_then(Value::as_str).unwrap_or("");
    let stderr = result.get("stderr").and_then(Value::as_str).unwrap_or("");
    let record = json!({
        "exit_code": status,
        "stdout": stdout,
        "stderr": stderr,
        "machine": machine,
        "operation": op.id,
    });
    if let Some(rf) = opt_str(matches, "result-file") {
        let mut bytes = serde_json::to_vec_pretty(&record)
            .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
        bytes.push(b'\n');
        sw_client_cli_core::fs::write_atomic(std::path::Path::new(rf), &bytes, 0o600, 0o700)?;
    }

    emit_structured_or(ctx, &record, |ctx| {
        if !stdout.is_empty() {
            let _ = write!(ctx.io.stdout, "{stdout}");
        }
        if !stderr.is_empty() {
            let _ = write!(ctx.io.stderr, "{stderr}");
        }
        if stdout.is_empty() && stderr.is_empty() && status != 0 {
            writeln_out(ctx, &format!("command exited with status {status}"))?;
        }
        Ok(())
    })?;
    if status != 0 {
        return Err(CliError::new(
            "SW_EXEC_FAILED",
            format!("command exited with status {status}"),
        )
        .with_quiet()
        .with_exit_code(status));
    }
    Ok(())
}
