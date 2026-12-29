//! `sw run` command: run declared workload, raw command (`-- <argv...>`), or package.json script.

use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, parse_timeout_arg,
    submit_and_follow_json, writeln_out,
};

/// Builds the `sw run` clap command.
pub fn command() -> Command {
    Command::new("run")
        .about("Run a declared workload, raw command (-- <argv...>), or package.json script")
        .arg(Arg::new("workload").help("Declared workload name or machine ref"))
        .arg(
            Arg::new("where")
                .long("where")
                .help("Execution placement: auto, local, or remote"),
        )
        .arg(
            Arg::new("shards")
                .long("shards")
                .value_parser(clap::value_parser!(u32)),
        )
        .arg(Arg::new("detach").long("detach").action(ArgAction::SetTrue))
        .arg(
            Arg::new("allow-payg")
                .long("allow-payg")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("budget-per-hour")
                .long("budget-per-hour")
                .value_parser(clap::value_parser!(f64)),
        )
        .arg(Arg::new("instance").long("instance"))
        .arg(Arg::new("keep").long("keep").action(ArgAction::SetTrue))
        .arg(Arg::new("dir").long("dir"))
        .arg(Arg::new("manifest").long("manifest"))
        .arg(Arg::new("key").long("key"))
        .arg(
            Arg::new("install-if-needed")
                .long("install-if-needed")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("list").long("list").action(ArgAction::SetTrue))
        .arg(Arg::new("plain").long("plain").action(ArgAction::SetTrue))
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
                .help("Timeout (integer seconds or Go duration, e.g. 5m, 1m30s)"),
        )
        .arg(Arg::new("argv").last(true).num_args(0..))
}

/// Executes `sw run`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let workload = opt_str(matches, "workload");
    let argv: Vec<String> = matches
        .get_many::<String>("argv")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    let list = matches.get_flag("list");
    let where_mode = opt_str(matches, "where");
    let detach = matches.get_flag("detach");
    let allow_payg = matches.get_flag("allow-payg");
    let keep = matches.get_flag("keep");
    let key = opt_str(matches, "key");
    let timeout = match opt_str(matches, "timeout") {
        Some(raw) => Some(parse_timeout_arg(raw)?),
        None => None,
    };

    if list {
        let dir = opt_str(matches, "dir")
            .map(Path::new)
            .unwrap_or_else(|| Path::new("."));
        let manifest_path = opt_str(matches, "manifest")
            .map(Path::new)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| dir.join(".somewhere").join("workloads.yaml"));
        let exists = manifest_path.is_file();
        let payload = json!({
            "manifest": manifest_path.display().to_string(),
            "exists": exists,
            "workloads": [],
        });
        return emit_structured_or(ctx, &payload, |ctx| {
            if exists {
                writeln_out(ctx, &format!("Manifest: {}", manifest_path.display()))
            } else {
                writeln_out(ctx, "No workloads declared in .somewhere/workloads.yaml")
            }
        });
    }

    if workload.is_none() && argv.is_empty() {
        return Err(CliError::new(
            "SW_USAGE",
            "specify a workload name or a command after --",
        ));
    }

    let mut args = json!({
        "allow_payg": allow_payg,
        "keep": keep,
    });
    if let Some(w) = workload {
        args["workload"] = json!(w);
    }
    if !argv.is_empty() {
        args["command"] = json!(argv);
    }
    if let Some(m) = where_mode {
        args["mode"] = json!(m);
    }
    if let Some(inst) = opt_str(matches, "instance") {
        args["instance"] = json!(inst);
    }
    if let Some(shards) = matches.get_one::<u32>("shards") {
        args["shards"] = json!(shards);
    }
    if let Some(budget) = matches.get_one::<f64>("budget-per-hour") {
        args["budget_per_hour"] = json!(budget);
    }
    if let Some(dir) = opt_str(matches, "dir") {
        args["cwd"] = json!(dir);
    }
    if let Some(d) = timeout {
        args["timeout_seconds"] = json!(d.as_secs().max(1));
    }

    let client = open_daemon(ctx)?;
    let (op, _) =
        submit_and_follow_json(ctx, &client, sw_names::OFFLOAD_RUN_V1, &args, key, detach)?;
    if detach {
        let payload = json!({ "operation": op.id, "state": op.state, "detached": true });
        return emit_structured_or(ctx, &payload, |ctx| writeln_out(ctx, &op.id));
    }
    let result = extract_op_result(&op);
    if let Some(log_file) = opt_str(matches, "log-file") {
        let body = format!(
            "{}{}",
            result.get("stdout").and_then(Value::as_str).unwrap_or(""),
            result.get("stderr").and_then(Value::as_str).unwrap_or("")
        );
        sw_client_cli_core::fs::write_atomic(Path::new(log_file), body.as_bytes(), 0o600, 0o700)?;
    }

    emit_structured_or(ctx, &result, |ctx| {
        if let Some(stdout) = result.get("stdout").and_then(Value::as_str)
            && !stdout.is_empty()
        {
            let tail = matches.get_one::<usize>("tail").copied().unwrap_or(0);
            let output = if tail > 0 {
                tail_lines(stdout, tail)
            } else {
                stdout.to_owned()
            };
            write!(ctx.io.stdout, "{output}")
                .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))?;
            return Ok(());
        }
        writeln_out(ctx, &format!("Run {} ({})", op.id, op.state))
    })
}

/// Verifies an artifact payload's SHA-256 hex digest (case-insensitive, stripping optional `sha256:`).
pub fn verify_artifact_digest(bytes: &[u8], expected_sha256: &str) -> CliResult<String> {
    let got = crate::fs_sync::format_hex(&Sha256::digest(bytes));
    let want = expected_sha256
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(expected_sha256.trim());
    if !want.eq_ignore_ascii_case(&got) {
        return Err(CliError::new(
            "SW_RUN_ARTIFACT_DIGEST",
            format!("artifact digest {got} does not match expected {want}"),
        ));
    }
    Ok(got)
}

fn tail_lines(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= count {
        return text.to_owned();
    }
    let mut joined = lines[lines.len() - count..].join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    joined
}
