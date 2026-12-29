//! `sw dev` command (hidden legacy; `dev push` / `dev reset` remain mountable by `cli-bin`).

use std::fs;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::dev_gc::{
    delete_machine_best_effort, resolve_dev_default_provider, run_down, run_exec_like, run_gc,
    run_status,
};
use crate::dev_plan::{
    build_initial_manifest, build_next_manifest, build_pre_mutation_manifest,
    collect_sync_candidates, plan_dev_sync,
};
use crate::dev_state::{
    DevState, default_dev_machine_name, default_dev_repo_dir, dev_hash_manifest_path,
    dev_state_path, load_dev_hash_manifest, load_dev_state, resolve_git_context,
    save_dev_hash_manifest, save_dev_state, split_target_provider,
};
use crate::dev_sync::{delete_remote_files, prepare_remote_upload_targets, sync_files_over_daemon};
use crate::helpers::{
    emit_structured_or, open_daemon, opt_str, submit_and_follow_json, writeln_err, writeln_out,
};

/// Builds the hidden `sw dev` clap command (without `push`/`reset`, which `cli-bin` may mount
/// from `sw-client-cli-updater`).
pub fn command() -> Command {
    Command::new("dev")
        .hide(true)
        .about("Manage persistent remote development sandboxes")
        .subcommand_required(true)
        .subcommand(
            Command::new("up")
                .about("Create a persistent remote sandbox for this worktree")
                .arg(Arg::new("provider").long("provider"))
                .arg(Arg::new("name").long("name"))
                .arg(Arg::new("target").long("target"))
                .arg(Arg::new("repo-dir").long("repo-dir"))
                .arg(
                    Arg::new("memory-mib")
                        .long("memory-mib")
                        .value_parser(clap::value_parser!(i64)),
                )
                .arg(Arg::new("resource-profile").long("resource-profile"))
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("sync")
                .about("Delta-sync commits, edits, and untracked files to the bound sandbox")
                .arg(Arg::new("target").long("target"))
                .arg(Arg::new("repo-dir").long("repo-dir"))
                .arg(Arg::new("full").long("full").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("run")
                .about("Delta-sync then execute a command inside the bound remote sandbox")
                .arg(Arg::new("target").long("target"))
                .arg(Arg::new("repo-dir").long("repo-dir"))
                .arg(Arg::new("timeout").long("timeout"))
                .arg(Arg::new("full").long("full").action(ArgAction::SetTrue))
                .arg(
                    Arg::new("no-sync")
                        .long("no-sync")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("argv").last(true).required(true).num_args(1..)),
        )
        .subcommand(
            Command::new("exec")
                .about("Execute a command inside the bound remote sandbox without syncing")
                .arg(Arg::new("target").long("target"))
                .arg(Arg::new("repo-dir").long("repo-dir"))
                .arg(Arg::new("timeout").long("timeout"))
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                )
                .arg(Arg::new("argv").last(true).required(true).num_args(1..)),
        )
        .subcommand(
            Command::new("status")
                .about("Show the current worktree's bound remote sandbox")
                .arg(Arg::new("target").long("target"))
                .arg(Arg::new("repo-dir").long("repo-dir")),
        )
        .subcommand(
            Command::new("down")
                .about("Destroy the bound remote sandbox and remove its local binding")
                .arg(Arg::new("target").long("target"))
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(
            Command::new("gc")
                .about("Destroy orphaned dev sandboxes not bound to any local worktree")
                .arg(Arg::new("provider").long("provider"))
                .arg(
                    Arg::new("dry-run")
                        .long("dry-run")
                        .action(ArgAction::SetTrue),
                ),
        )
}

/// Dispatches non-push `sw dev <subcommand>` calls.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let Some((sub, sub_m)) = matches.subcommand() else {
        return Err(CliError::new("SW_USAGE", "specify a dev subcommand"));
    };
    match sub {
        "up" => run_up(ctx, sub_m),
        "sync" => run_sync(ctx, sub_m),
        "run" => run_exec_like(ctx, sub_m, !sub_m.get_flag("no-sync")),
        "exec" => run_exec_like(ctx, sub_m, false),
        "status" => run_status(ctx, sub_m),
        "down" => run_down(ctx, sub_m),
        "gc" => run_gc(ctx, sub_m),
        other => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown dev subcommand {other:?}"),
        )),
    }
}

fn run_up(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let memory_mib = matches.get_one::<i64>("memory-mib").copied();
    if let Some(mem) = memory_mib
        && mem <= 0
    {
        return Err(CliError::new(
            "SW_USAGE",
            "--memory-mib must be a positive integer",
        ));
    }
    let profile = matches
        .get_one::<String>("resource-profile")
        .map(|s| s.trim().to_owned());
    if let Some(ref p) = profile {
        if p.is_empty() {
            return Err(CliError::new(
                "SW_USAGE",
                "--resource-profile must not be empty; choose standard or solver",
            ));
        }
        if !matches!(p.as_str(), "standard" | "solver") {
            return Err(CliError::new(
                "SW_USAGE",
                format!("unknown --resource-profile {p:?}; choose standard or solver"),
            ));
        }
    }

    let git = resolve_git_context(ctx)?;
    let state_file = dev_state_path(&git.git_dir);
    let repo_dir = opt_str(matches, "repo-dir")
        .map(str::to_owned)
        .unwrap_or_else(|| default_dev_repo_dir(&git.repo_root));
    let (resolved_target, prov, machine_name) = match opt_str(matches, "target") {
        Some(t) => {
            let (p, n) = split_target_provider(t);
            (t.to_owned(), p.to_owned(), n.to_owned())
        }
        None => {
            let p = opt_str(matches, "provider")
                .map(str::to_owned)
                .unwrap_or_else(|| resolve_dev_default_provider(ctx));
            let n = opt_str(matches, "name")
                .map(str::to_owned)
                .unwrap_or_else(|| default_dev_machine_name(&git.repo_root));
            (format!("{p}/{n}"), p, n)
        }
    };
    let dry_run = matches.get_flag("dry-run");
    let state_str = state_file.display().to_string();
    let payload = json!({
        "target": resolved_target,
        "provider": prov,
        "name": machine_name,
        "repo_dir": repo_dir,
        "memory_mib": memory_mib.unwrap_or(0),
        "resource_profile": profile.as_deref().unwrap_or(""),
        "state_file": state_str,
        "dry_run": dry_run,
    });
    if dry_run {
        return emit_structured_or(ctx, &payload, |ctx| {
            let mut line =
                format!("action=up target={resolved_target} repo_dir={repo_dir} state={state_str}");
            if let Some(mem) = memory_mib {
                line.push_str(&format!(" memory_mib={mem}"));
            }
            if let Some(ref p) = profile {
                line.push_str(&format!(" resource_profile={p}"));
            }
            writeln_out(ctx, &line)
        });
    }

    let mut create_args = json!({ "machine": resolved_target });
    if !prov.is_empty() {
        create_args["instance"] = json!(prov);
    }
    if let Some(mem) = memory_mib {
        create_args["memory_mib"] = json!(mem);
    }
    if let Some(ref p) = profile {
        create_args["resource_profile"] = json!(p);
    }
    let client = open_daemon(ctx)?;
    submit_and_follow_json(
        ctx,
        &client,
        sw_names::MACHINE_CREATE_V1,
        &create_args,
        None,
        false,
    )?;

    let setup_res = (|| -> CliResult<()> {
        let cands = collect_sync_candidates(ctx, &git.repo_root, "")?;
        let head_cands = collect_sync_candidates(ctx, &git.repo_root, &git.head_sha)?;
        let mut manifest = build_initial_manifest(
            ctx,
            &git.repo_root,
            &resolved_target,
            &repo_dir,
            &git.head_sha,
            &cands.files,
        )?;
        if !head_cands.deleted.is_empty() {
            delete_remote_files(
                ctx,
                &client,
                &resolved_target,
                &repo_dir,
                &head_cands.deleted,
            )?;
        }
        if let Err(err) = sync_files_over_daemon(
            ctx,
            &client,
            &resolved_target,
            &repo_dir,
            &git.repo_root,
            &cands.files,
        ) {
            if err.message.contains("cannot replace directory") {
                prepare_remote_upload_targets(
                    ctx,
                    &client,
                    &resolved_target,
                    &repo_dir,
                    &cands.files,
                )?;
                sync_files_over_daemon(
                    ctx,
                    &client,
                    &resolved_target,
                    &repo_dir,
                    &git.repo_root,
                    &cands.files,
                )?;
            } else {
                return Err(err);
            }
        }
        save_dev_state(
            &state_file,
            &DevState {
                target: resolved_target.clone(),
                repo_dir: repo_dir.clone(),
                base_sha: git.head_sha.clone(),
                worktree_path: git.repo_root.display().to_string(),
            },
        )?;
        if let Err(err) =
            save_dev_hash_manifest(&dev_hash_manifest_path(&git.git_dir), &mut manifest)
        {
            let _ = fs::remove_file(&state_file);
            return Err(err);
        }
        Ok(())
    })();

    if let Err(err) = setup_res {
        if let Err(del_err) = delete_machine_best_effort(ctx, &client, &resolved_target) {
            let _ = writeln_err(
                ctx,
                &format!(
                    "warning: failed to clean up sandbox {resolved_target} after initial setup failure: {}",
                    del_err.message
                ),
            );
        }
        return Err(err);
    }

    emit_structured_or(ctx, &payload, |ctx| writeln_out(ctx, &resolved_target))
}

pub(crate) fn perform_dev_sync(
    ctx: &mut CliCtx<'_>,
    target_override: Option<&str>,
    repo_dir_override: Option<&str>,
    full: bool,
    dry_run: bool,
) -> CliResult<Value> {
    let git = resolve_git_context(ctx)?;
    let state_file = dev_state_path(&git.git_dir);
    let (mut st, bound) = load_dev_state(&state_file)?;
    let resolved_target = match target_override {
        Some(t) => t.to_owned(),
        None if bound => st.target.clone(),
        None => {
            return Err(CliError::new(
                "SW_DEV_NOT_BOUND",
                "no remote sandbox is bound to this worktree",
            )
            .with_hint("Run `sw dev up` first or pass `--target <provider>/<machine>`."));
        }
    };
    let resolved_repo_dir = repo_dir_override
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .or_else(|| (!st.repo_dir.is_empty()).then(|| st.repo_dir.clone()))
        .unwrap_or_else(|| default_dev_repo_dir(&git.repo_root));
    let same_bound_dest = bound && resolved_target == st.target && resolved_repo_dir == st.repo_dir;
    let persist_manifest = !bound || same_bound_dest;
    let eff_base = if same_bound_dest {
        st.base_sha.clone()
    } else {
        String::new()
    };
    let mut res = json!({
        "target": resolved_target,
        "repo_dir": resolved_repo_dir,
        "base_sha": eff_base,
        "head_sha": git.head_sha,
        "full": full,
        "dry_run": dry_run,
        "state_file": state_file.display().to_string(),
        "files": 0,
        "deleted": 0,
        "skipped": 0,
        "bytes": 0,
    });
    if dry_run {
        return Ok(res);
    }

    let manifest_path = dev_hash_manifest_path(&git.git_dir);
    let prev_manifest = if persist_manifest {
        load_dev_hash_manifest(&manifest_path)
    } else {
        None
    };
    let plan = plan_dev_sync(
        ctx,
        &git.repo_root,
        &eff_base,
        &git.head_sha,
        &resolved_target,
        &resolved_repo_dir,
        full,
        persist_manifest,
        same_bound_dest,
        prev_manifest.as_ref(),
    )?;
    let has_mutations =
        !plan.to_remove_dirs.is_empty() || !plan.to_delete.is_empty() || !plan.to_upload.is_empty();
    if has_mutations {
        let client = open_daemon(ctx)?;
        if persist_manifest {
            let mut inflight = build_pre_mutation_manifest(
                &resolved_target,
                &resolved_repo_dir,
                &eff_base,
                prev_manifest.as_ref(),
                !plan.manifest_valid,
                &plan,
            );
            save_dev_hash_manifest(&manifest_path, &mut inflight)?;
        }
        let prep_paths = if !plan.manifest_valid && !plan.to_upload.is_empty() {
            let mut merged = plan.to_remove_dirs.clone();
            merged.extend(plan.to_upload.iter().cloned());
            merged.sort();
            merged.dedup();
            merged
        } else {
            plan.to_remove_dirs.clone()
        };
        if !prep_paths.is_empty() {
            prepare_remote_upload_targets(
                ctx,
                &client,
                &resolved_target,
                &resolved_repo_dir,
                &prep_paths,
            )?;
        }
        if !plan.to_delete.is_empty() {
            delete_remote_files(
                ctx,
                &client,
                &resolved_target,
                &resolved_repo_dir,
                &plan.to_delete,
            )?;
            res["deleted"] = json!(plan.to_delete.len());
        }
        if !plan.to_upload.is_empty() {
            let summary = sync_files_over_daemon(
                ctx,
                &client,
                &resolved_target,
                &resolved_repo_dir,
                &git.repo_root,
                &plan.to_upload,
            )?;
            res["files"] = json!(summary.files);
            res["bytes"] = json!(summary.bytes);
            res["sha256"] = json!(summary.sha256);
        }
    }
    res["skipped"] = json!(plan.skipped);

    if persist_manifest {
        let mut next = build_next_manifest(
            ctx,
            &git.repo_root,
            &resolved_target,
            &resolved_repo_dir,
            &git.head_sha,
            prev_manifest.as_ref(),
            &plan,
        )?;
        if same_bound_dest && st.base_sha != git.head_sha {
            st.base_sha = git.head_sha.clone();
            save_dev_state(&state_file, &st)?;
        }
        let changed = !plan.manifest_valid
            || has_mutations
            || prev_manifest.as_ref().is_none_or(|p| {
                p.base_sha != git.head_sha || p.tracked_dirty != next.tracked_dirty
            });
        if changed {
            save_dev_hash_manifest(&manifest_path, &mut next)?;
        }
    }
    Ok(res)
}

fn run_sync(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let res = perform_dev_sync(
        ctx,
        opt_str(matches, "target"),
        opt_str(matches, "repo-dir"),
        matches.get_flag("full"),
        matches.get_flag("dry-run"),
    )?;
    emit_structured_or(ctx, &res, |ctx| {
        let target = res["target"].as_str().unwrap_or("");
        let head = res["head_sha"].as_str().unwrap_or("");
        if res["dry_run"].as_bool() == Some(true) {
            let base = res["base_sha"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            let full_s = if res["full"].as_bool() == Some(true) {
                " full=true"
            } else {
                ""
            };
            writeln_out(
                ctx,
                &format!("action=sync target={target} base={base} head={head}{full_s}"),
            )
        } else {
            let short = &head[..head.len().min(7)];
            writeln_out(ctx, &format!("synced {target} ({short})"))
        }
    })
}
