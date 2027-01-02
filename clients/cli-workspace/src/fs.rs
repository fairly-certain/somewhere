//! `sw fs` command tree and basic primitives (`read`, `write`, `patch`, `rm`, `ls`).

use base64::Engine as _;
use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use similar::TextDiff;
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::table::HumanTable;

use crate::fs_ops::{scope_args, validate_scope};
use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, submit_and_follow_json,
    submit_typed_and_follow_json, writeln_out,
};

/// Builds the `sw fs` clap command with all subcommands including `sync`, `push`, `pull`,
/// `transfer`, and `artifacts`.
pub fn command() -> Command {
    Command::new("fs")
        .about("Read, write, patch, search, list, sync, and run commands inside a running machine through swd")
        .subcommand_required(true)
        .subcommand(read_cmd())
        .subcommand(write_cmd())
        .subcommand(patch_cmd())
        .subcommand(rm_cmd())
        .subcommand(ls_cmd())
        .subcommand(crate::fs_ops::search_cmd())
        .subcommand(crate::fs_ops::outline_cmd())
        .subcommand(crate::fs_ops::capsule_cmd())
        .subcommand(crate::fs_ops::eval_cmd())
        .subcommand(crate::fs_ops::run_cmd())
        .subcommand(crate::fs_sync::sync_command())
        .subcommand(crate::fs_sync::push_command())
        .subcommand(crate::fs_sync::pull_command())
        .subcommand(crate::transfer_artifacts::transfer_command())
        .subcommand(crate::transfer_artifacts::artifacts_command())
}

/// Dispatches `sw fs <subcommand>`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let Some((sub, sub_m)) = matches.subcommand() else {
        return Err(CliError::new("SW_USAGE", "specify an fs subcommand"));
    };
    match sub {
        "read" => run_read(ctx, sub_m),
        "write" => run_write(ctx, sub_m),
        "patch" => run_patch(ctx, sub_m),
        "rm" => run_rm(ctx, sub_m),
        "ls" => run_ls(ctx, sub_m),
        "search" => crate::fs_ops::run_search(ctx, sub_m),
        "outline" => crate::fs_ops::run_outline(ctx, sub_m),
        "capsule" => crate::fs_ops::run_capsule(ctx, sub_m),
        "eval" => crate::fs_ops::run_eval(ctx, sub_m),
        "run" => crate::fs_ops::run_fs_run(ctx, sub_m),
        "sync" => crate::fs_sync::run_sync(ctx, sub_m),
        "push" => crate::fs_sync::run_push(ctx, sub_m),
        "pull" => crate::fs_sync::run_pull(ctx, sub_m),
        "transfer" => crate::transfer_artifacts::run_transfer(ctx, sub_m),
        "artifacts" => crate::transfer_artifacts::run_artifacts(ctx, sub_m),
        other => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown fs subcommand {other:?}"),
        )),
    }
}

fn read_cmd() -> Command {
    scope_args(
        Command::new("read")
            .about("Read a file (or line range) from a running machine")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("path").required(true))
            .arg(
                Arg::new("lines")
                    .long("lines")
                    .help("1-indexed line range: start:end, :end, start:, or line"),
            ),
    )
}

fn write_cmd() -> Command {
    scope_args(
        Command::new("write")
            .about("Write a file inside a running machine")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("path").required(true))
            .arg(
                Arg::new("from")
                    .long("from")
                    .help("Local source file (defaults to stdin)"),
            )
            .arg(
                Arg::new("mode")
                    .long("mode")
                    .help("Octal POSIX permission mode (e.g. 0644)"),
            )
            .arg(
                Arg::new("mkdir")
                    .long("mkdir")
                    .action(ArgAction::SetTrue)
                    .help("Create parent directories"),
            )
            .arg(Arg::new("stream").long("stream").action(ArgAction::SetTrue)),
    )
}

fn patch_cmd() -> Command {
    scope_args(
        Command::new("patch")
            .about("Apply an exact replacement or unified diff patch inside a running machine")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("path").required(true))
            .arg(Arg::new("old").long("old").help("Exact text to replace"))
            .arg(Arg::new("new").long("new").help("Replacement text"))
            .arg(
                Arg::new("all")
                    .long("all")
                    .action(ArgAction::SetTrue)
                    .help("Replace all occurrences"),
            )
            .arg(
                Arg::new("diff")
                    .long("diff")
                    .help("Apply a unified diff from this host file (or - for stdin)"),
            ),
    )
}

fn rm_cmd() -> Command {
    scope_args(
        Command::new("rm")
            .about("Remove a file or directory inside a running machine")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("path").required(true))
            .arg(
                Arg::new("recursive")
                    .short('r')
                    .long("recursive")
                    .action(ArgAction::SetTrue),
            ),
    )
}

fn ls_cmd() -> Command {
    scope_args(
        Command::new("ls")
            .about("List directory entries inside a running machine")
            .arg(Arg::new("machine").required(true))
            .arg(Arg::new("path").default_value("."))
            .arg(
                Arg::new("all")
                    .short('a')
                    .long("all")
                    .action(ArgAction::SetTrue),
            ),
    )
}

/// Parses a 1-indexed inclusive line range (`"10:50"`, `":50"`, `"10:"`, or `"42"`).
pub fn parse_line_range(spec: &str) -> CliResult<(usize, usize)> {
    let s = spec.trim();
    if s.is_empty() {
        return Ok((0, 0));
    }
    let Some((left, right)) = s.split_once(':') else {
        let n = s.parse::<usize>().ok().filter(|&n| n >= 1).ok_or_else(|| {
            CliError::new(
                "SW_FS_LINES_INVALID",
                format!("invalid --lines {spec:?}: expected start:end or a positive line number"),
            )
        })?;
        return Ok((n, n));
    };
    let start = if left.trim().is_empty() {
        1
    } else {
        left.trim()
            .parse::<usize>()
            .ok()
            .filter(|&n| n >= 1)
            .ok_or_else(|| {
                CliError::new(
                    "SW_FS_LINES_INVALID",
                    format!("invalid --lines start {left:?}: must be >= 1"),
                )
            })?
    };
    let end = if right.trim().is_empty() {
        0
    } else {
        right
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|&n| n >= start)
            .ok_or_else(|| {
                CliError::new(
                    "SW_FS_LINES_INVALID",
                    format!("invalid --lines end {right:?}: must be >= {start}"),
                )
            })?
    };
    Ok((start, end))
}

/// Computes a unified diff between `old` and `new` for `path` using `similar`.
pub fn unified_diff(path: &str, old: &str, new: &str) -> String {
    TextDiff::from_lines(old, new)
        .unified_diff()
        .header(&format!("a/{path}"), &format!("b/{path}"))
        .to_string()
}

use crate::fs_sync::{is_sensitive_mode, is_workspace_scoped, stream_verified_write};

const INLINE_WRITE_MAX_BYTES: usize = 8 * 1024;

fn should_stream_write(
    explicit_stream: bool,
    mode: Option<&str>,
    byte_len: usize,
    path: &str,
) -> bool {
    explicit_stream
        || mode.is_some_and(is_sensitive_mode)
        || mode.is_some()
        || byte_len > INLINE_WRITE_MAX_BYTES
        || !is_workspace_scoped(path)
}

fn run_read(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let path = matches
        .get_one::<String>("path")
        .map(String::as_str)
        .unwrap_or("");
    let line_spec = opt_str(matches, "lines").unwrap_or("");
    let (start_line, end_line) = parse_line_range(line_spec)?;
    let item = sw_intent_types::workspace::WorkspaceReadItem {
        path: path.to_owned(),
        start_line: (start_line > 0).then_some(start_line as u64),
        end_line: (end_line > 0).then_some(end_line as u64),
        ..sw_intent_types::workspace::WorkspaceReadItem::default()
    };
    let args = sw_intent_types::workspace::WorkspaceRead {
        machine: machine.to_owned(),
        repository: repo.map(str::to_owned),
        root: root.map(str::to_owned),
        items: vec![item],
        ..sw_intent_types::workspace::WorkspaceRead::default()
    };
    let client = open_daemon(ctx)?;
    let (op, _) = submit_typed_and_follow_json(ctx, &client, &args, None, false)?;
    let result = extract_op_result(&op);
    let content = extract_read_content(path, &result)?;
    let payload =
        json!({ "machine": machine, "path": path, "content": content, "bytes": content.len() });
    emit_structured_or(ctx, &payload, |ctx| {
        write!(ctx.io.stdout, "{content}")
            .map_err(|e| CliError::new("SW_IO", format!("write stdout: {e}")))
    })
}

fn fs_problem_err(path: &str, err: &Value) -> CliError {
    let code = err
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("SW_FS_ERROR");
    let msg = err
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("filesystem error");
    CliError::new(code.to_owned(), format!("{path}: {msg}"))
}

fn extract_read_content(path: &str, result: &Value) -> CliResult<String> {
    let item = result
        .get("items")
        .or_else(|| result.get("files"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());
    if let Some(err) = item.and_then(|f| f.get("error")).filter(|e| !e.is_null()) {
        return Err(fs_problem_err(path, err));
    }
    if item
        .and_then(|f| f.get("truncated"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err(CliError::new(
            "SW_FS_TRUNCATED",
            format!(
                "{path}: file exceeded the read budget and was truncated; pass --max-bytes or use sw machine cp"
            ),
        ));
    }
    item.and_then(|f| f.get("content"))
        .or_else(|| result.get("content"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            CliError::new(
                "SW_PROTOCOL_ERROR",
                format!("{path}: workspace.read.v1 returned neither content nor an error"),
            )
        })
}

fn check_ls_error(path: &str, result: &Value) -> CliResult<()> {
    match result.get("error").filter(|e| !e.is_null()) {
        Some(err) => Err(fs_problem_err(path, err)),
        None => Ok(()),
    }
}

fn run_write(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let path = matches
        .get_one::<String>("path")
        .map(String::as_str)
        .unwrap_or("");
    let mode = opt_str(matches, "mode");
    if let Some(m) = mode
        && u32::from_str_radix(m, 8).is_err()
    {
        return Err(CliError::new(
            "SW_FS_MODE_INVALID",
            format!("invalid octal --mode {m:?}"),
        ));
    }
    let bytes = match opt_str(matches, "from") {
        Some(p) => std::fs::read(p)
            .map_err(|e| CliError::new("SW_FS_SOURCE_UNREADABLE", format!("read {p}: {e}")))?,
        None => {
            let mut buf = Vec::new();
            ctx.io.stdin.read_to_end(&mut buf).map_err(|e| {
                CliError::new("SW_FS_SOURCE_UNREADABLE", format!("read stdin: {e}"))
            })?;
            buf
        }
    };
    let mkdir = matches.get_flag("mkdir");
    let force_stream = should_stream_write(matches.get_flag("stream"), mode, bytes.len(), path);
    let client = open_daemon(ctx)?;
    if force_stream {
        let dir = repo
            .map(|r| format!("stack/{r}"))
            .or_else(|| root.map(str::to_owned));
        let (op_id, sha) = stream_verified_write(
            ctx,
            &client,
            machine,
            path,
            dir.as_deref(),
            &bytes,
            mkdir,
            mode,
        )?;
        let payload = json!({
            "machine": machine,
            "path": path,
            "bytes": bytes.len(),
            "sha256": sha,
            "streamed": true,
            "operation": op_id,
        });
        return emit_structured_or(ctx, &payload, |ctx| {
            writeln_out(
                ctx,
                &format!("Wrote {} bytes to {machine}:{path}", bytes.len()),
            )
        });
    }
    let mut edit = json!({
        "path": path,
        "op": "write_file",
        "create_parents": mkdir,
        "overwrite": true,
    });
    if let Ok(text) = String::from_utf8(bytes.clone()) {
        edit["content"] = json!(text);
    } else {
        edit["content_base64"] = json!(base64::engine::general_purpose::STANDARD.encode(&bytes));
    }
    let mut args = json!({ "machine": machine, "edits": [edit] });
    if let Some(r) = repo {
        args["repository"] = json!(r);
    }
    if let Some(r) = root {
        args["root"] = json!(r);
    }
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::WORKSPACE_PATCH_V1,
        &args,
        None,
        false,
    )?;
    let payload =
        json!({ "machine": machine, "path": path, "bytes": bytes.len(), "operation": op.id });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(
            ctx,
            &format!("Wrote {} bytes to {machine}:{path}", bytes.len()),
        )
    })
}

fn run_patch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let path = matches
        .get_one::<String>("path")
        .map(String::as_str)
        .unwrap_or("");
    let client = open_daemon(ctx)?;
    if let Some(df) = opt_str(matches, "diff") {
        let diff_text = if df == "-" {
            let mut s = String::new();
            ctx.io.stdin.read_to_string(&mut s).map_err(|e| {
                CliError::new("SW_FS_DIFF_UNREADABLE", format!("read diff stdin: {e}"))
            })?;
            s
        } else {
            std::fs::read_to_string(df)
                .map_err(|e| CliError::new("SW_FS_DIFF_UNREADABLE", format!("read {df}: {e}")))?
        };
        let script = r#"target="$1"; case "$target" in "~") target="$HOME" ;; "~/"*) target="$HOME/${target#"~/"}" ;; esac; patch --batch --forward -u -- "$target""#;
        let args = sw_intent_types::machines::MachineExec {
            machine: machine.to_owned(),
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                script.to_owned(),
                "sw-fs-patch".to_owned(),
                path.to_owned(),
            ],
            stdin: Some(diff_text),
            dir: repo
                .map(|r| format!("stack/{r}"))
                .or_else(|| root.map(str::to_owned)),
            ..sw_intent_types::machines::MachineExec::default()
        };
        let (op, _) = submit_typed_and_follow_json(ctx, &client, &args, None, false)?;
        let result = extract_op_result(&op);
        return emit_structured_or(ctx, &result, |ctx| {
            writeln_out(ctx, &format!("Patched {machine}:{path} (op={})", op.id))
        });
    }
    let (Some(old), Some(new)) = (
        matches.get_one::<String>("old"),
        matches.get_one::<String>("new"),
    ) else {
        return Err(CliError::new(
            "SW_FS_PATCH_MODE_INVALID",
            "specify either --old and --new, or --diff <file|->",
        ));
    };
    let edit = json!({
        "path": path,
        "op": "replace_exact",
        "target": old,
        "replacement": new,
        "replace_all": matches.get_flag("all"),
    });
    let mut args = json!({ "machine": machine, "edits": [edit] });
    if let Some(r) = repo {
        args["repository"] = json!(r);
    }
    if let Some(r) = root {
        args["root"] = json!(r);
    }
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::WORKSPACE_PATCH_V1,
        &args,
        None,
        false,
    )?;
    let result = extract_op_result(&op);
    emit_structured_or(ctx, &result, |ctx| {
        writeln_out(ctx, &format!("Patched {machine}:{path} (op={})", op.id))
    })
}

fn run_rm(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let path = matches
        .get_one::<String>("path")
        .map(String::as_str)
        .unwrap_or("");
    let flag = if matches.get_flag("recursive") {
        "-rf"
    } else {
        "-f"
    };
    let args = sw_intent_types::machines::MachineExec {
        machine: machine.to_owned(),
        argv: vec![
            "rm".to_owned(),
            flag.to_owned(),
            "--".to_owned(),
            path.to_owned(),
        ],
        dir: repo.or(root).map(str::to_owned),
        ..sw_intent_types::machines::MachineExec::default()
    };
    let client = open_daemon(ctx)?;
    let (op, _) = submit_typed_and_follow_json(ctx, &client, &args, None, false)?;
    let payload = json!({ "machine": machine, "path": path, "removed": true, "operation": op.id });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, &format!("Removed {machine}:{path}"))
    })
}

fn run_ls(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let (repo, root) = validate_scope(matches)?;
    let machine = matches
        .get_one::<String>("machine")
        .map(String::as_str)
        .unwrap_or("");
    let path = opt_str(matches, "path").unwrap_or(".");
    let args = sw_intent_types::workspace::WorkspaceList {
        machine: machine.to_owned(),
        repository: repo.map(str::to_owned),
        root: root.map(str::to_owned),
        path: path.to_owned(),
        include_hidden: Some(matches.get_flag("all")),
        ..sw_intent_types::workspace::WorkspaceList::default()
    };
    let client = open_daemon(ctx)?;
    let (op, _) = submit_typed_and_follow_json(ctx, &client, &args, None, false)?;
    let result = extract_op_result(&op);
    check_ls_error(path, &result)?;
    emit_structured_or(ctx, &result, |ctx| {
        let mut table = HumanTable::new(ctx.opts.no_color, ["KIND", "SIZE", "NAME"]);
        if let Some(entries) = result.get("entries").and_then(Value::as_array) {
            for e in entries {
                table.add_row([
                    e.get("kind").and_then(Value::as_str).unwrap_or("-"),
                    &e.get("size")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        .to_string(),
                    e.get("name").and_then(Value::as_str).unwrap_or(""),
                ]);
            }
        }
        table
            .render(ctx.io.stdout)
            .map_err(|e| CliError::new("SW_IO", e.to_string()))
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use sw_client_cli_core::output::Format;
    use sw_client_cli_core::process::CommandRunner;
    use sw_client_core::PersistedArguments;

    use super::*;
    use crate::tests_dev::{FakeGitRunner, MockDaemon, run_with_runner};

    #[test]
    fn write_over_8kib_streams_instead_of_inlining_patch() {
        assert!(!should_stream_write(false, None, 8 * 1024, "src/lib.rs"));
        assert!(should_stream_write(false, None, 8 * 1024 + 1, "src/lib.rs"));

        let dir = tempfile::tempdir().expect("tempdir");
        let srv = MockDaemon::start(
            dir.path(),
            "fs-write-stream.sock",
            vec![json!({
                "machine": "docker/m1",
                "provider_instance": "docker",
                "fleet": { "name": "m1", "provider": "docker" },
                "observed": "running"
            })],
        );
        let runner: Arc<dyn CommandRunner> = Arc::new(FakeGitRunner {
            repo_root: dir.path().to_path_buf(),
            git_dir: dir.path().join(".git"),
            head_sha: "abc".to_owned(),
            worktrees: Vec::new(),
        });
        let payload = vec![b'a'; 20 * 1024];
        let (res, _, _) = run_with_runner(
            crate::core_commands(),
            &["sw", "fs", "write", "docker/m1", "big.txt"],
            srv.paths.clone(),
            Format::Json,
            runner,
            &payload,
            false,
        );
        assert!(res.is_ok(), "20 KiB write failed: {res:?}");
        let intents = srv.captured_intents();
        assert_eq!(intents.len(), 1);
        assert_eq!(intents[0].0, sw_names::MACHINE_EXEC_V1);
        assert_eq!(intents[0].1["stream"], true);
        let encoded = serde_json::to_vec(&intents[0].1).expect("encode exec args");
        assert!(
            encoded.len() <= PersistedArguments::MAX,
            "streamed write intent exceeded PersistedArguments::MAX ({} > {})",
            encoded.len(),
            PersistedArguments::MAX
        );
    }

    #[test]
    fn read_and_ls_fail_closed_on_fs_errors_and_read_prefers_items() {
        let esc = json!({"items": [{"path": "../secret", "error": {"code": "escape_refused", "message": "no .."}}]});
        let err = extract_read_content("../secret", &esc).expect_err("escape refused");
        assert_eq!(err.code, "escape_refused");
        assert!(err.message.contains("no .."), "{}", err.message);

        let missing = json!({"items": [{"path": "nope", "error": {"code": "not_found", "message": "missing"}}]});
        assert_eq!(
            extract_read_content("nope", &missing).unwrap_err().code,
            "not_found"
        );

        let ok = json!({"items": [{"content": "from-items"}], "files": [{"content": "old"}]});
        assert_eq!(extract_read_content("a.txt", &ok).unwrap(), "from-items");
        assert_eq!(
            extract_read_content("a.txt", &json!({"files": [{"content": "legacy"}]})).unwrap(),
            "legacy"
        );
        assert_eq!(
            extract_read_content(
                "a.txt",
                &json!({"items": [{"content": "ok", "error": null}]})
            )
            .unwrap(),
            "ok"
        );

        assert!(check_ls_error(".", &json!({"entries": []})).is_ok());
        assert!(check_ls_error(".", &json!({"entries": [], "error": null})).is_ok());
        let ls_err = check_ls_error(
            "/etc",
            &json!({"entries": [], "error": {"code": "escape_refused", "message": "leaves root"}}),
        )
        .unwrap_err();
        assert_eq!(ls_err.code, "escape_refused");
        assert!(ls_err.message.contains("leaves root"), "{}", ls_err.message);
    }
}
