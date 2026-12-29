//! `sw dev status`, `sw dev down`, and `sw dev gc` handlers.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use clap::ArgMatches;
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::DaemonClient;
use sw_client_cli_core::error::CliResult;
use sw_client_cli_core::process::CommandSpec;

use crate::dev_state::{
    DEV_DEFAULT_PROVIDER, default_dev_repo_dir, dev_hash_manifest_path, dev_state_path,
    is_dev_sandbox_name, load_dev_state, resolve_git_context, shell_quote_remote_path,
};
use crate::helpers::{
    emit_structured_or, extract_op_result, machine_bare_name, machine_provider, open_daemon,
    opt_str, parse_timeout_arg, provider_hourly_rate_known, read_machine_rows, read_provider_rows,
    submit_and_follow_json, writeln_err, writeln_out,
};

pub(crate) fn delete_machine_best_effort(
    ctx: &mut CliCtx<'_>,
    client: &DaemonClient,
    target: &str,
) -> CliResult<()> {
    let args = json!({ "machine": target, "force": true });
    submit_and_follow_json(ctx, client, sw_names::MACHINE_DELETE_V1, &args, None, false)?;
    Ok(())
}

pub(crate) fn run_status(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let git = resolve_git_context(ctx)?;
    let state_file = dev_state_path(&git.git_dir);
    let (st, mut bound) = load_dev_state(&state_file)?;
    let mut target = st.target;
    let mut repo_dir = st.repo_dir;
    if let Some(t) = opt_str(matches, "target") {
        target = t.to_owned();
        bound = true;
    }
    if let Some(rd) = opt_str(matches, "repo-dir") {
        repo_dir = rd.to_owned();
    }
    let state_str = state_file.display().to_string();
    let payload = json!({
        "bound": bound,
        "target": target,
        "repo_dir": repo_dir,
        "base_sha": st.base_sha,
        "state_file": state_str,
    });
    emit_structured_or(ctx, &payload, |ctx| {
        if !bound {
            writeln_out(ctx, &format!("unbound (state file: {state_str})"))
        } else {
            let base = if st.base_sha.is_empty() {
                "unknown"
            } else {
                st.base_sha.as_str()
            };
            writeln_out(
                ctx,
                &format!("target={target} repo_dir={repo_dir} base={base} state={state_str}"),
            )
        }
    })
}

pub(crate) fn run_down(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let git = resolve_git_context(ctx)?;
    let state_file = dev_state_path(&git.git_dir);
    let (st, mut bound) = load_dev_state(&state_file)?;
    let target = match opt_str(matches, "target") {
        Some(t) => {
            bound = true;
            t.to_owned()
        }
        None => st.target,
    };
    let dry_run = matches.get_flag("dry-run");
    let state_str = state_file.display().to_string();
    if !bound || dry_run {
        let payload = json!({
            "bound": bound,
            "target": target,
            "state_file": state_str,
            "dry_run": dry_run,
        });
        return emit_structured_or(ctx, &payload, |ctx| {
            if !bound {
                writeln_err(ctx, "remote-dev: no sandbox bound to this worktree")
            } else {
                writeln_out(
                    ctx,
                    &format!("action=down target={target} state={state_str}"),
                )
            }
        });
    }
    let client = open_daemon(ctx)?;
    let args = json!({ "machine": target, "force": true });
    let (op, _) = submit_and_follow_json(
        ctx,
        &client,
        sw_names::MACHINE_DELETE_V1,
        &args,
        None,
        false,
    )?;
    let _ = fs::remove_file(&state_file);
    let _ = fs::remove_file(dev_hash_manifest_path(&git.git_dir));
    let payload = json!({
        "bound": true,
        "target": target,
        "state_file": state_str,
        "destroyed": true,
        "operation": op.id,
    });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, &format!("destroyed {target}"))
    })
}

fn active_worktree_targets(ctx: &CliCtx<'_>) -> BTreeMap<String, String> {
    let mut bound = BTreeMap::new();
    let Ok(out) =
        ctx.runner
            .run(&CommandSpec::new("git").args(["worktree", "list", "--porcelain"]))
    else {
        return bound;
    };
    if !out.success {
        return bound;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(wt) = line.trim().strip_prefix("worktree ") else {
            continue;
        };
        if wt.is_empty() {
            continue;
        }
        let Ok(gd_out) = ctx.runner.run(
            &CommandSpec::new("git")
                .cwd(wt)
                .args(["rev-parse", "--git-dir"]),
        ) else {
            continue;
        };
        if !gd_out.success {
            continue;
        }
        let raw_gd = String::from_utf8_lossy(&gd_out.stdout).trim().to_owned();
        let gd = PathBuf::from(&raw_gd);
        let gd = if gd.is_absolute() {
            gd
        } else {
            PathBuf::from(wt).join(gd)
        };
        if let Ok((st, true)) = load_dev_state(&dev_state_path(&gd)) {
            bound.insert(st.target, wt.to_owned());
        }
    }
    bound
}

pub(crate) fn run_gc(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let dry_run = matches.get_flag("dry-run");
    let provider_filter = opt_str(matches, "provider").unwrap_or("");
    let bound_targets = active_worktree_targets(ctx);
    let client = open_daemon(ctx)?;
    let rows = read_machine_rows(&client)?;

    let mut kept = Vec::new();
    let mut orphans = Vec::new();
    let mut destroyed = Vec::new();
    let mut failed = Vec::new();
    for row in &rows {
        let name = machine_bare_name(row);
        if name.is_empty() {
            continue;
        }
        let prov = machine_provider(row);
        let target = if !prov.is_empty() && !name.contains('/') {
            format!("{prov}/{name}")
        } else {
            name.to_owned()
        };
        if !provider_filter.is_empty() && prov != provider_filter {
            continue;
        }
        if let Some(wt) = bound_targets.get(&target) {
            kept.push(json!({ "target": target, "worktree_path": wt }));
            continue;
        }
        if !is_dev_sandbox_name(&target) {
            continue;
        }
        let entry = json!({ "target": target, "reason": "unbound dev sandbox" });
        orphans.push(entry.clone());
        if dry_run {
            continue;
        }
        match delete_machine_best_effort(ctx, &client, &target) {
            Ok(()) => destroyed.push(entry),
            Err(err) => failed.push(json!({
                "target": target,
                "reason": "unbound dev sandbox",
                "error": err.message,
            })),
        }
    }
    let payload = json!({
        "dry_run": dry_run,
        "kept": kept,
        "orphans": orphans,
        "destroyed": destroyed,
        "failed": failed,
    });
    emit_structured_or(ctx, &payload, |ctx| {
        for k in &kept {
            writeln_out(
                ctx,
                &format!(
                    "keep {} (worktree: {})",
                    k["target"].as_str().unwrap_or(""),
                    k["worktree_path"].as_str().unwrap_or("")
                ),
            )?;
        }
        if dry_run {
            for o in &orphans {
                writeln_out(
                    ctx,
                    &format!(
                        "would-destroy {} ({})",
                        o["target"].as_str().unwrap_or(""),
                        o["reason"].as_str().unwrap_or("")
                    ),
                )?;
            }
            writeln_out(
                ctx,
                &format!("gc dry-run: kept={} orphans={}", kept.len(), orphans.len()),
            )
        } else {
            for d in &destroyed {
                writeln_out(
                    ctx,
                    &format!(
                        "destroyed {} ({})",
                        d["target"].as_str().unwrap_or(""),
                        d["reason"].as_str().unwrap_or("")
                    ),
                )?;
            }
            for f in &failed {
                let _ = writeln_err(
                    ctx,
                    &format!(
                        "failed {}: {}",
                        f["target"].as_str().unwrap_or(""),
                        f["error"].as_str().unwrap_or("")
                    ),
                );
            }
            writeln_out(
                ctx,
                &format!(
                    "gc: kept={} destroyed={} failed={}",
                    kept.len(),
                    destroyed.len(),
                    failed.len()
                ),
            )
        }
    })
}

/// Resolves the default provider for `sw dev up`, falling back to `boat-dev`.
pub(crate) fn resolve_dev_default_provider(ctx: &CliCtx<'_>) -> String {
    let Ok(client) = DaemonClient::open(&ctx.daemon) else {
        return DEV_DEFAULT_PROVIDER.to_owned();
    };
    let Ok(rows) = read_provider_rows(&client) else {
        return DEV_DEFAULT_PROVIDER.to_owned();
    };
    if rows.is_empty() {
        return DEV_DEFAULT_PROVIDER.to_owned();
    }
    if rows.iter().any(|r| {
        r.get("instance").and_then(Value::as_str) == Some(DEV_DEFAULT_PROVIDER)
            && is_startable_provider(r)
            && !is_included_pool_exhausted(r)
    }) {
        return DEV_DEFAULT_PROVIDER.to_owned();
    }
    let mut cands: Vec<&Value> = rows
        .iter()
        .filter(|r| {
            is_startable_provider(r)
                && !is_included_pool_exhausted(r)
                && r.get("economics")
                    .and_then(|e| e.get("billing_model"))
                    .and_then(Value::as_str)
                    == Some("included_pool")
        })
        .collect();
    if cands.is_empty() {
        return DEV_DEFAULT_PROVIDER.to_owned();
    }
    cands.sort_by(|a, b| {
        let (ri, ki) = provider_hourly_rate_known(a);
        let (rj, kj) = provider_hourly_rate_known(b);
        kj.cmp(&ki)
            .then_with(|| ri.total_cmp(&rj))
            .then_with(|| {
                let pa = a.get("primary").and_then(Value::as_bool).unwrap_or(false);
                let pb = b.get("primary").and_then(Value::as_bool).unwrap_or(false);
                pb.cmp(&pa)
            })
            .then_with(|| {
                let ia = a.get("instance").and_then(Value::as_str).unwrap_or("");
                let ib = b.get("instance").and_then(Value::as_str).unwrap_or("");
                ia.cmp(ib)
            })
    });
    cands[0]
        .get("instance")
        .and_then(Value::as_str)
        .unwrap_or(DEV_DEFAULT_PROVIDER)
        .to_owned()
}

fn is_startable_provider(row: &Value) -> bool {
    let inst = row.get("instance").and_then(Value::as_str).unwrap_or("");
    if inst.trim().is_empty()
        || row.get("catalog_only").and_then(Value::as_bool) == Some(true)
        || row.get("health").and_then(Value::as_str) != Some("ok")
    {
        return false;
    }
    row.get("economics")
        .and_then(|e| e.get("quotas"))
        .and_then(|q| q.get("can_start"))
        .and_then(Value::as_bool)
        != Some(false)
}

fn is_included_pool_exhausted(row: &Value) -> bool {
    let Some(a) = row.get("economics").and_then(|e| e.get("allowance")) else {
        return false;
    };
    let total = a.get("included_total_usd").and_then(Value::as_f64);
    let rem = a.get("included_remaining_usd").and_then(Value::as_f64);
    matches!((total, rem), (Some(t), Some(r)) if t > 0.0 && r <= 0.0)
}

pub(crate) fn run_exec_like(
    ctx: &mut CliCtx<'_>,
    matches: &ArgMatches,
    with_sync: bool,
) -> CliResult<()> {
    let target_override = opt_str(matches, "target");
    let repo_dir_override = opt_str(matches, "repo-dir");
    let dry_run = matches.get_flag("dry-run");
    if with_sync {
        let _ = crate::dev::perform_dev_sync(
            ctx,
            target_override,
            repo_dir_override,
            matches.get_flag("full"),
            dry_run,
        )?;
    }
    let git = resolve_git_context(ctx)?;
    let (st, bound) = load_dev_state(&dev_state_path(&git.git_dir))?;
    let resolved_target = match target_override {
        Some(t) => t.to_owned(),
        None if bound => st.target,
        None => {
            return Err(sw_client_cli_core::error::CliError::new(
                "SW_DEV_NOT_BOUND",
                "no remote sandbox is bound to this worktree",
            )
            .with_hint("Run `sw dev up` first or pass `--target <provider>/<machine>`."));
        }
    };
    let resolved_repo_dir = repo_dir_override
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .or_else(|| (!st.repo_dir.is_empty()).then_some(st.repo_dir))
        .unwrap_or_else(|| default_dev_repo_dir(&git.repo_root));
    let argv: Vec<String> = matches
        .get_many::<String>("argv")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    if dry_run {
        let cmd_str = argv.join(" ");
        let payload = json!({
            "target": resolved_target,
            "repo_dir": resolved_repo_dir,
            "argv": argv,
            "dry_run": true,
        });
        return emit_structured_or(ctx, &payload, |ctx| {
            writeln_out(
                ctx,
                &format!(
                    "action=exec target={resolved_target} repo_dir={resolved_repo_dir} command={cmd_str}"
                ),
            )
        });
    }
    let mut exec_argv = argv;
    let mut exec_dir = Some(resolved_repo_dir.clone());
    if resolved_repo_dir == "~" || resolved_repo_dir.starts_with("~/") {
        let cd = format!(
            "cd {} && exec \"$@\"",
            shell_quote_remote_path(&resolved_repo_dir)
        );
        let mut wrapped = vec!["/bin/sh".to_owned(), "-c".to_owned(), cd, "--".to_owned()];
        wrapped.extend(exec_argv);
        exec_argv = wrapped;
        exec_dir = None;
    } else if resolved_repo_dir.starts_with('/') {
        let mut wrapped = vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "cd \"$1\" && shift && exec \"$@\"".to_owned(),
            "--".to_owned(),
            resolved_repo_dir,
        ];
        wrapped.extend(exec_argv);
        exec_argv = wrapped;
        exec_dir = None;
    }
    let mut args = json!({ "machine": resolved_target, "argv": exec_argv });
    if let Some(dir) = exec_dir {
        args["dir"] = json!(dir);
    }
    if let Some(raw_t) = opt_str(matches, "timeout") {
        let dur = parse_timeout_arg(raw_t)?;
        args["timeout_seconds"] = json!(dur.as_secs().max(1));
    }
    let client = open_daemon(ctx)?;
    let (op, _) =
        submit_and_follow_json(ctx, &client, sw_names::MACHINE_EXEC_V1, &args, None, false)?;
    let result = extract_op_result(&op);
    let status = result
        .get("status")
        .or_else(|| result.get("exit_code"))
        .and_then(Value::as_i64)
        .unwrap_or(0) as i32;
    let stdout = result.get("stdout").and_then(Value::as_str).unwrap_or("");
    let stderr = result.get("stderr").and_then(Value::as_str).unwrap_or("");
    emit_structured_or(ctx, &result, |ctx| {
        if !stdout.is_empty() {
            let _ = write!(ctx.io.stdout, "{stdout}");
        }
        if !stderr.is_empty() {
            let _ = write!(ctx.io.stderr, "{stderr}");
        }
        Ok(())
    })?;
    if status != 0 {
        return Err(sw_client_cli_core::error::CliError::new(
            "SW_DEV_FAILED",
            format!("remote command exited with status {status}"),
        )
        .with_exit_code(status)
        .with_quiet());
    }
    Ok(())
}
