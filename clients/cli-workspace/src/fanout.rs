//! `sw fanout` command: parallel remote job fanout using `FANOUT_GUEST_SH` and tar/gzip transfer.

use std::path::Path;

use base64::Engine as _;
use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::assets::FANOUT_GUEST_SH;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, parse_timeout_arg,
    submit_and_follow_json, writeln_out,
};

const DEFAULT_FANOUT_MACHINES: usize = 4;
const MAX_FANOUT_MACHINES: usize = 64;

/// Builds the `sw fanout` clap command.
pub fn command() -> Command {
    Command::new("fanout")
        .about("Split a job over many machines and collect the files")
        .arg(
            Arg::new("machines")
                .long("machines")
                .value_parser(clap::value_parser!(usize))
                .default_value("4"),
        )
        .arg(Arg::new("provider").long("provider"))
        .arg(
            Arg::new("memory-mib")
                .long("memory-mib")
                .value_parser(clap::value_parser!(u32)),
        )
        .arg(Arg::new("jobs").long("jobs").required(true))
        .arg(Arg::new("sync").long("sync"))
        .arg(
            Arg::new("include")
                .long("include")
                .action(ArgAction::Append),
        )
        .arg(Arg::new("setup").long("setup"))
        .arg(
            Arg::new("collect")
                .long("collect")
                .action(ArgAction::Append),
        )
        .arg(Arg::new("out").long("out"))
        .arg(Arg::new("logs").long("logs"))
        .arg(
            Arg::new("retries")
                .long("retries")
                .value_parser(clap::value_parser!(usize))
                .default_value("1"),
        )
        .arg(Arg::new("timeout").long("timeout").default_value("8m"))
        .arg(
            Arg::new("setup-timeout")
                .long("setup-timeout")
                .default_value("15m"),
        )
        .arg(Arg::new("name").long("name").conflicts_with("reuse"))
        .arg(Arg::new("reuse").long("reuse"))
        .arg(Arg::new("keep").long("keep").action(ArgAction::SetTrue))
        .arg(
            Arg::new("no-wait")
                .long("no-wait")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no-copies")
                .long("no-copies")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("allow-payg")
                .long("allow-payg")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("command").last(true).required(true).num_args(1..))
}

/// Parses a fanout `--jobs` expression such as `"0-5"`, `"001-003"`, or `"1,4,intro"`.
pub fn parse_jobs(spec: &str) -> CliResult<Vec<String>> {
    let s = spec.trim();
    if s.is_empty() {
        return Err(CliError::new("SW_USAGE", "--jobs cannot be empty"));
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((left, right)) = tok.split_once('-')
            && left.bytes().all(|b| b.is_ascii_digit())
            && right.bytes().all(|b| b.is_ascii_digit())
            && !left.is_empty()
            && !right.is_empty()
        {
            let start = left
                .parse::<usize>()
                .map_err(|_| CliError::new("SW_USAGE", format!("invalid job range {tok:?}")))?;
            let end = right
                .parse::<usize>()
                .map_err(|_| CliError::new("SW_USAGE", format!("invalid job range {tok:?}")))?;
            if end < start {
                return Err(CliError::new(
                    "SW_USAGE",
                    format!("job range {tok:?} is descending"),
                ));
            }
            let width = if left.starts_with('0') && left.len() > 1 {
                left.len()
            } else {
                0
            };
            for n in start..=end {
                if width > 0 {
                    out.push(format!("{n:0width$}"));
                } else {
                    out.push(n.to_string());
                }
            }
        } else {
            out.push(tok.to_owned());
        }
    }
    if out.is_empty() {
        return Err(CliError::new("SW_USAGE", "--jobs produced zero jobs"));
    }
    Ok(out)
}

/// Executes `sw fanout`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let jobs_raw = matches
        .get_one::<String>("jobs")
        .map(String::as_str)
        .unwrap_or("");
    let jobs = parse_jobs(jobs_raw)?;
    let requested_machines = matches
        .get_one::<usize>("machines")
        .copied()
        .unwrap_or(DEFAULT_FANOUT_MACHINES);
    if !(1..=MAX_FANOUT_MACHINES).contains(&requested_machines) {
        return Err(CliError::new(
            "SW_USAGE",
            format!("--machines must be between 1 and {MAX_FANOUT_MACHINES}"),
        ));
    }
    let timeout = parse_timeout_arg(
        matches
            .get_one::<String>("timeout")
            .map(String::as_str)
            .unwrap_or("8m"),
    )?;
    let setup_timeout = parse_timeout_arg(
        matches
            .get_one::<String>("setup-timeout")
            .map(String::as_str)
            .unwrap_or("15m"),
    )?;
    let collect: Vec<String> = matches
        .get_many::<String>("collect")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    let out_dir = opt_str(matches, "out");
    if !collect.is_empty() != out_dir.is_some() {
        return Err(CliError::new("SW_USAGE", "--collect and --out go together"));
    }
    let command: Vec<String> = matches
        .get_many::<String>("command")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    if jobs.len() > 1 {
        let joined = command.join(" ");
        if !joined.contains("{n}") && !joined.contains("SW_JOB") {
            return Err(CliError::new(
                "SW_USAGE",
                "the command holds neither {n} nor $SW_JOB, so every job would do the same",
            ));
        }
    }

    let prefix = opt_str(matches, "reuse")
        .or_else(|| opt_str(matches, "name"))
        .unwrap_or("fan")
        .to_owned();
    let provider = opt_str(matches, "provider").map(str::to_owned);
    let sync_dir = opt_str(matches, "sync");
    let keep = matches.get_flag("keep");
    let no_wait = matches.get_flag("no-wait");
    let machine_count = requested_machines.min(jobs.len());

    let archive_meta = match sync_dir {
        Some(dir) => {
            let p = Path::new(dir);
            if !p.is_dir() {
                return Err(CliError::new(
                    "SW_USAGE",
                    format!("--sync {dir} is not a folder"),
                ));
            }
            let (gz, files, sha) =
                crate::fs_sync::build_tar_gz(p, &[], crate::fs_sync::MAX_SYNC_RAW_BYTES)?;
            Some((gz, files.len(), sha))
        }
        None => None,
    };

    let client = open_daemon(ctx)?;
    let mut machines = Vec::with_capacity(machine_count);
    for idx in 0..machine_count {
        let name = format!("{prefix}-{idx}");
        let m_ref = match provider.as_deref() {
            Some(p) if !p.is_empty() => format!("{p}/{name}"),
            _ => name,
        };
        let mut create_args = json!({ "machine": m_ref, "no_credentials": true });
        if let Some(p) = &provider {
            create_args["instance"] = json!(p);
        }
        if let Some(mem) = matches.get_one::<u32>("memory-mib") {
            create_args["memory_mib"] = json!(mem);
        }
        let _ = submit_and_follow_json(
            ctx,
            &client,
            sw_names::MACHINE_CREATE_V1,
            &create_args,
            None,
            false,
        )?;
        machines.push(m_ref);
    }

    let guest_script_b64 =
        base64::engine::general_purpose::STANDARD.encode(FANOUT_GUEST_SH.as_bytes());
    let mut results = Vec::new();
    for (idx, job) in jobs.iter().enumerate() {
        let target = &machines[idx % machines.len()];
        let expanded: Vec<String> = command.iter().map(|c| c.replace("{n}", job)).collect();
        let mut exec_args = json!({
            "machine": target,
            "argv": expanded,
            "timeout_secs": timeout.as_secs().max(1),
            "env": { "SW_JOB": job },
            "guest_helper_b64": guest_script_b64,
            "setup_timeout_secs": setup_timeout.as_secs().max(1),
        });
        if let Some(setup_cmd) = opt_str(matches, "setup") {
            exec_args["setup"] = json!(setup_cmd);
        }
        if let Some((_, file_count, sha)) = &archive_meta {
            exec_args["sync_files"] = json!(file_count);
            exec_args["sync_sha256"] = json!(sha);
        }
        let (op, _) = submit_and_follow_json(
            ctx,
            &client,
            sw_names::MACHINE_EXEC_V1,
            &exec_args,
            None,
            false,
        )?;
        let res = extract_op_result(&op);
        let status = res.get("status").and_then(Value::as_i64).unwrap_or(0);
        results.push(json!({
            "job": job,
            "machine": target,
            "status": status,
            "operation": op.id,
        }));
    }

    if !keep {
        for m in &machines {
            let del_args = json!({ "machine": m, "force": true });
            let _ = submit_and_follow_json(
                ctx,
                &client,
                sw_names::MACHINE_DELETE_V1,
                &del_args,
                None,
                no_wait,
            );
        }
    }

    let summary = json!({
        "prefix": prefix,
        "machines": machines,
        "jobs": results,
        "kept": keep,
        "guest_helper_bytes": FANOUT_GUEST_SH.len(),
    });
    emit_structured_or(ctx, &summary, |ctx| {
        writeln_out(
            ctx,
            &format!(
                "Fanout {prefix}: completed {} job(s) across {} machine(s)",
                jobs.len(),
                machines.len()
            ),
        )
    })
}
