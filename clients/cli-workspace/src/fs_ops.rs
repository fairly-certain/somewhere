//! Advanced `sw fs` operations (`search`, `outline`, `capsule`, `eval`, `run`).

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, parse_timeout_arg,
    submit_and_follow_json, submit_typed_and_follow_json, writeln_out,
};

pub(crate) fn scope_args(cmd: Command) -> Command {
    cmd.arg(
        Arg::new("repo")
            .long("repo")
            .help("Manifest repository or relative path under ~/stack"),
    )
    .arg(
        Arg::new("root")
            .long("root")
            .help("Directory under ~ (e.g. ~/work)"),
    )
}

pub(crate) fn validate_scope(matches: &ArgMatches) -> CliResult<(Option<&str>, Option<&str>)> {
    let repo = opt_str(matches, "repo");
    let root = opt_str(matches, "root");
    if repo.is_some() && root.is_some() {
        return Err(CliError::new(
            "SW_FS_SCOPE_INVALID",
            "specify either --repo or --root, not both",
        ));
    }
    Ok((repo, root))
}

pub(crate) fn search_cmd() -> Command {
    scope_args(
        Command::new("search")
            .about("Search code inside a running machine")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("pattern").required(true))
            .arg(Arg::new("path").long("path"))
            .arg(Arg::new("glob").long("glob").action(ArgAction::Append))
            .arg(
                Arg::new("literal")
                    .short('F')
                    .long("literal")
                    .action(ArgAction::SetTrue),
            )
            .arg(
                Arg::new("ignore-case")
                    .short('i')
                    .long("ignore-case")
                    .action(ArgAction::SetTrue),
            )
            .arg(
                Arg::new("max-matches")
                    .long("max-matches")
                    .value_parser(clap::value_parser!(u32)),
            )
            .arg(
                Arg::new("context-lines")
                    .short('C')
                    .long("context-lines")
                    .value_parser(clap::value_parser!(u32)),
            ),
    )
}

pub(crate) fn outline_cmd() -> Command {
    scope_args(
        Command::new("outline")
            .about("Extract compact symbol outlines in a running machine")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("path"))
            .arg(Arg::new("files").long("files").action(ArgAction::Append))
            .arg(
                Arg::new("depth")
                    .long("depth")
                    .value_parser(clap::value_parser!(u32)),
            )
            .arg(
                Arg::new("max-files")
                    .long("max-files")
                    .value_parser(clap::value_parser!(u32)),
            )
            .arg(
                Arg::new("imports")
                    .long("imports")
                    .action(ArgAction::SetTrue),
            )
            .arg(
                Arg::new("exclude-tests")
                    .long("exclude-tests")
                    .action(ArgAction::SetTrue),
            )
            .arg(
                Arg::new("exported-only")
                    .long("exported-only")
                    .action(ArgAction::SetTrue),
            ),
    )
}

pub(crate) fn capsule_cmd() -> Command {
    scope_args(
        Command::new("capsule")
            .about("Orient in a running machine's checkout in one compact call")
            .arg(Arg::new("machine").required(true))
            .arg(
                Arg::new("depth")
                    .long("depth")
                    .value_parser(clap::value_parser!(u32)),
            ),
    )
}

pub(crate) fn eval_cmd() -> Command {
    scope_args(
        Command::new("eval")
            .about("Run a short JavaScript or Python Code-Mode script inside a running machine")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("code").long("code"))
            .arg(Arg::new("lang").long("lang").default_value("js"))
            .arg(Arg::new("write").long("write").action(ArgAction::SetTrue))
            .arg(
                Arg::new("timeout")
                    .long("timeout")
                    .help("Timeout (integer seconds or Go duration, e.g. 30s, 1m30s)"),
            )
            .arg(
                Arg::new("max-output")
                    .long("max-output")
                    .value_parser(clap::value_parser!(u64)),
            ),
    )
}

pub(crate) fn run_cmd() -> Command {
    scope_args(
        Command::new("run")
            .about("Run commands or parallel steps inside a running machine without a login shell")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("step").long("step").action(ArgAction::Append))
            .arg(
                Arg::new("parallel")
                    .long("parallel")
                    .action(ArgAction::SetTrue),
            )
            .arg(
                Arg::new("raw-ansi")
                    .long("raw-ansi")
                    .action(ArgAction::SetTrue),
            )
            .arg(
                Arg::new("keep-stderr")
                    .long("keep-stderr")
                    .action(ArgAction::SetTrue),
            )
            .arg(
                Arg::new("tail")
                    .long("tail")
                    .value_parser(clap::value_parser!(u32)),
            )
            .arg(
                Arg::new("stdout-tail")
                    .long("stdout-tail")
                    .value_parser(clap::value_parser!(u32)),
            )
            .arg(
                Arg::new("stderr-tail")
                    .long("stderr-tail")
                    .value_parser(clap::value_parser!(u32)),
            )
            .arg(Arg::new("grep").long("grep"))
            .arg(
                Arg::new("context-lines")
                    .long("context-lines")
                    .value_parser(clap::value_parser!(u32))
                    .default_value("2"),
            )
            .arg(
                Arg::new("exclusive-write")
                    .long("exclusive-write")
                    .action(ArgAction::SetTrue),
            )
            .arg(
                Arg::new("timeout")
                    .long("timeout")
                    .help("Timeout (integer seconds or Go duration, e.g. 30, 3s, 1m30s, 500ms)"),
            )
            .arg(
                Arg::new("max-output")
                    .long("max-output")
                    .value_parser(clap::value_parser!(u64)),
            )
            .arg(Arg::new("argv").last(true).num_args(0..)),
    )
}

pub(crate) fn run_search(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let pattern = matches
        .get_one::<String>("pattern")
        .map(String::as_str)
        .unwrap_or("");
    let ignore_case = matches.get_flag("ignore-case");
    let args = sw_intent_types::workspace::WorkspaceSearch {
        machine: machine.to_owned(),
        repository: repo.map(str::to_owned),
        root: root.map(str::to_owned),
        pattern: pattern.to_owned(),
        path: opt_str(matches, "path").map(str::to_owned),
        literal: matches.get_flag("literal"),
        case_sensitive: ignore_case.then_some(false),
        globs: matches
            .get_many::<String>("glob")
            .map(|vals| vals.cloned().collect())
            .unwrap_or_default(),
        max_matches: matches.get_one::<u32>("max-matches").map(|&n| u64::from(n)),
        context_lines: matches
            .get_one::<u32>("context-lines")
            .map(|&n| u64::from(n)),
        ..sw_intent_types::workspace::WorkspaceSearch::default()
    };
    let client = open_daemon(ctx)?;
    let (op, _) = submit_typed_and_follow_json(ctx, &client, &args, None, false)?;
    let result = extract_op_result(&op);
    emit_structured_or(ctx, &result, |ctx| {
        if let Some(arr) = result.get("matches").and_then(Value::as_array) {
            for m in arr {
                writeln_out(
                    ctx,
                    &format!(
                        "{}:{}:{}",
                        m.get("path").and_then(Value::as_str).unwrap_or(""),
                        m.get("line").and_then(Value::as_u64).unwrap_or(0),
                        m.get("text").and_then(Value::as_str).unwrap_or("")
                    ),
                )?;
            }
        }
        Ok(())
    })
}

pub(crate) fn run_outline(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let mut args = json!({
        "machine": machine,
        "imports": matches.get_flag("imports"),
        "exclude_tests": matches.get_flag("exclude-tests"),
        "exported_only": matches.get_flag("exported-only"),
    });
    if let Some(r) = repo {
        args["repo"] = json!(r);
    }
    if let Some(r) = root {
        args["root"] = json!(r);
    }
    if let Some(p) = opt_str(matches, "path") {
        args["path"] = json!(p);
    }
    if let Some(d) = matches.get_one::<u32>("depth") {
        args["depth"] = json!(d);
    }
    if let Some(m) = matches.get_one::<u32>("max-files") {
        args["max_files"] = json!(m);
    }
    if let Some(f) = matches.get_many::<String>("files") {
        args["files"] = json!(f.collect::<Vec<_>>());
    }
    let client = open_daemon(ctx)?;
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::WORKSPACE_OUTLINE_V1,
        &args,
        None,
        false,
    )?;
    let result = extract_op_result(&op);
    emit_structured_or(ctx, &result, |ctx| writeln_out(ctx, &result.to_string()))
}

pub(crate) fn run_capsule(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let mut args = json!({ "machine": machine });
    if let Some(r) = repo {
        args["repo"] = json!(r);
    }
    if let Some(r) = root {
        args["root"] = json!(r);
    }
    if let Some(d) = matches.get_one::<u32>("depth") {
        args["depth"] = json!(d);
    }
    let client = open_daemon(ctx)?;
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::WORKSPACE_CAPSULE_V1,
        &args,
        None,
        false,
    )?;
    let result = extract_op_result(&op);
    emit_structured_or(ctx, &result, |ctx| writeln_out(ctx, &result.to_string()))
}

pub(crate) fn run_eval(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let lang = opt_str(matches, "lang").unwrap_or("js");
    let code = match opt_str(matches, "code") {
        Some(c) => c.to_owned(),
        None => {
            let mut s = String::new();
            ctx.io
                .stdin
                .read_to_string(&mut s)
                .map_err(|e| CliError::new("SW_FS_EVAL_INVALID", format!("read stdin: {e}")))?;
            s
        }
    };
    let mut args = json!({
        "machine": machine,
        "lang": lang,
        "code": code,
        "write": matches.get_flag("write"),
    });
    if let Some(r) = repo {
        args["repo"] = json!(r);
    }
    if let Some(r) = root {
        args["root"] = json!(r);
    }
    if let Some(raw_t) = opt_str(matches, "timeout") {
        let dur = parse_timeout_arg(raw_t)?;
        args["timeout_secs"] = json!(dur.as_secs().max(1));
    }
    if let Some(max_out) = matches.get_one::<u64>("max-output") {
        args["max_output_bytes"] = json!(max_out);
    }
    let client = open_daemon(ctx)?;
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::WORKSPACE_EVAL_V1,
        &args,
        None,
        false,
    )?;
    let result = extract_op_result(&op);
    emit_structured_or(ctx, &result, |ctx| writeln_out(ctx, &result.to_string()))
}

pub(crate) fn run_fs_run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let steps: Vec<Value> = matches
        .get_many::<String>("step")
        .map(|vals| {
            vals.map(|spec| {
                let argv = shlex::split(spec).unwrap_or_else(|| vec![spec.clone()]);
                json!({ "argv": argv })
            })
            .collect()
        })
        .unwrap_or_default();
    let argv: Vec<String> = matches
        .get_many::<String>("argv")
        .map(|vals| vals.cloned().collect())
        .unwrap_or_default();
    if steps.is_empty() && argv.is_empty() {
        return Err(CliError::new(
            "SW_FS_RUN_INVALID",
            "provide either --step <cmd> or a command after --",
        ));
    }
    let mut args = json!({
        "machine": machine,
        "parallel": matches.get_flag("parallel"),
        "raw_ansi": matches.get_flag("raw-ansi"),
        "keep_stderr": matches.get_flag("keep-stderr"),
        "exclusive_write": matches.get_flag("exclusive-write"),
    });
    if !steps.is_empty() {
        args["steps"] = json!(steps);
    } else {
        args["argv"] = json!(argv);
    }
    if let Some(r) = repo {
        args["repo"] = json!(r);
    }
    if let Some(r) = root {
        args["root"] = json!(r);
    }
    if let Some(raw_t) = opt_str(matches, "timeout") {
        let dur = parse_timeout_arg(raw_t)?;
        args["timeout_ms"] = json!(dur.as_millis() as u64);
    }
    if let Some(t) = matches.get_one::<u32>("tail") {
        args["tail"] = json!(t);
    }
    if let Some(t) = matches.get_one::<u32>("stdout-tail") {
        args["stdout_tail"] = json!(t);
    }
    if let Some(t) = matches.get_one::<u32>("stderr-tail") {
        args["stderr_tail"] = json!(t);
    }
    if let Some(g) = opt_str(matches, "grep") {
        args["grep"] = json!(g);
    }
    if let Some(c) = matches.get_one::<u32>("context-lines") {
        args["context_lines"] = json!(c);
    }
    if let Some(m) = matches.get_one::<u64>("max-output") {
        args["max_output_bytes"] = json!(m);
    }
    let client = open_daemon(ctx)?;
    let (_, body) =
        submit_and_follow_json(ctx, &client, sw_names::WORKSPACE_RUN_V1, &args, None, false)?;
    let (result, output) = sw_client_cli_core::daemon::exec_result(&body)?;
    emit_structured_or(ctx, result, |ctx| {
        if !output.stdout.is_empty() || !output.stderr.is_empty() {
            return sw_client_cli_core::output::write_exec_streams(&mut ctx.io, &output);
        }
        writeln_out(ctx, &result.to_string())
    })
}
