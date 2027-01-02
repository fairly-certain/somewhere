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
    DevState, default_dev_machine_name_for, dev_hash_manifest_path, dev_state_path,
    load_dev_hash_manifest, load_dev_state, parse_dev_ttl, resolve_git_context,
    save_dev_hash_manifest, save_dev_state, split_target_provider, toolchain_fingerprint,
    worktree_dev_repo_dir,
};
use crate::dev_sync::{
    delete_remote_files, prepare_remote_upload_targets, reuse_ready_machine, sync_files_over_daemon,
};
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
                    Arg::new("reuse")
                        .long("reuse")
                        .action(ArgAction::SetTrue)
                        .help("Reuse an existing sandbox keyed by repo and toolchain fingerprint (default)"),
                )
                .arg(
                    Arg::new("no-reuse")
                        .long("no-reuse")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("reuse")
                        .help("Create a new sandbox even when one with the same key exists"),
                )
                .arg(
                    Arg::new("ttl")
                        .long("ttl")
                        .default_value("2h")
                        .help("Sliding lease TTL for the sandbox (e.g. 2h; 0 disables)"),
                )
                .arg(
                    Arg::new("destroy-on-error")
                        .long("destroy-on-error")
                        .action(ArgAction::SetTrue)
                        .help("Destroy a newly created sandbox when initial sync fails"),
                )
                .arg(
                    Arg::new("no-credentials")
                        .long("no-credentials")
                        .action(ArgAction::SetTrue)
                        .help("Skip pushing host credentials and base-baked org provisioning into the dev sandbox"),
                )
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
                .about("Release the bound remote sandbox (or destroy it with --destroy)")
                .arg(Arg::new("target").long("target"))
                .arg(
                    Arg::new("destroy")
                        .long("destroy")
                        .action(ArgAction::SetTrue)
                        .help("Destroy the sandbox instead of releasing it"),
                )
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
    let reuse = !matches.get_flag("no-reuse");
    let destroy_on_error = matches.get_flag("destroy-on-error");
    let no_credentials = matches.get_flag("no-credentials");
    let ttl_raw = opt_str(matches, "ttl").unwrap_or("2h");
    let ttl_secs = parse_dev_ttl(ttl_raw)?;

    let git = resolve_git_context(ctx)?;
    let state_file = dev_state_path(&git.git_dir);
    let toolchain_fp = toolchain_fingerprint(&git.repo_root);
    let repo_dir = opt_str(matches, "repo-dir")
        .map(str::to_owned)
        .unwrap_or_else(|| worktree_dev_repo_dir(&git.repo_root));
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
                .unwrap_or_else(|| {
                    let base = default_dev_machine_name_for(
                        &git.repo_root,
                        &git.git_dir,
                        &toolchain_fp,
                    );
                    if reuse {
                        base
                    } else {
                        use sw_client_core::{HostClock as _, SystemClock};
                        let suffix = u64::try_from(SystemClock.now_ms()).unwrap_or(0) & 0xffff;
                        format!("{base}-{suffix:04x}")
                    }
                });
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
        "reuse": reuse,
        "ttl": ttl_raw,
        "ttl_seconds": ttl_secs.unwrap_or(0),
        "toolchain_fingerprint": toolchain_fp,
        "destroy_on_error": destroy_on_error,
        "state_file": state_str,
        "dry_run": dry_run,
    });
    if dry_run {
        return emit_structured_or(ctx, &payload, |ctx| {
            let mut line = format!(
                "action=up target={resolved_target} repo_dir={repo_dir} reuse={reuse} ttl={ttl_raw} state={state_str}"
            );
            if let Some(mem) = memory_mib {
                line.push_str(&format!(" memory_mib={mem}"));
            }
            if let Some(ref p) = profile {
                line.push_str(&format!(" resource_profile={p}"));
            }
            writeln_out(ctx, &line)
        });
    }

    let client = open_daemon(ctx)?;
    let mut target = resolved_target.clone();
    let mut created = false;
    let mut need_create = !reuse;
    if reuse {
        match reuse_ready_machine(ctx, &client, &resolved_target)? {
            Some(machine) => target = machine,
            None => need_create = true,
        }
    }
    if need_create {
        let mut create_args = serde_json::Map::new();
        create_args.insert("machine".to_owned(), Value::String(resolved_target.clone()));
        if no_credentials {
            create_args.insert("no_credentials".to_owned(), Value::Bool(true));
        }
        if !prov.is_empty() {
            create_args.insert("instance".to_owned(), Value::String(prov.clone()));
        }
        if let Some(mem) = memory_mib {
            create_args.insert("memory_mib".to_owned(), Value::from(mem));
        }
        if let Some(ref p) = profile {
            create_args.insert("resource_profile".to_owned(), Value::String(p.clone()));
        }
        if let Some(secs) = ttl_secs {
            create_args.insert("ttl_seconds".to_owned(), Value::from(secs));
            create_args.insert("ttl_mode".to_owned(), Value::String("sliding".to_owned()));
            create_args.insert("reap_action".to_owned(), Value::String("delete".to_owned()));
        }
        submit_and_follow_json(
            ctx,
            &client,
            sw_names::MACHINE_CREATE_V1,
            &Value::Object(create_args),
            None,
            false,
        )?;
        created = true;
    }

    let setup_res = (|| -> CliResult<()> {
        let cands = collect_sync_candidates(ctx, &git.repo_root, "")?;
        let head_cands = collect_sync_candidates(ctx, &git.repo_root, &git.head_sha)?;
        let mut manifest = build_initial_manifest(
            ctx,
            &git.repo_root,
            &target,
            &repo_dir,
            &git.head_sha,
            &cands.files,
        )?;
        if !head_cands.deleted.is_empty() {
            delete_remote_files(ctx, &client, &target, &repo_dir, &head_cands.deleted)?;
        }
        if let Err(err) = sync_files_over_daemon(
            ctx,
            &client,
            &target,
            &repo_dir,
            &git.repo_root,
            &cands.files,
        ) {
            if err.message.contains("cannot replace directory") {
                prepare_remote_upload_targets(ctx, &client, &target, &repo_dir, &cands.files)?;
                sync_files_over_daemon(
                    ctx,
                    &client,
                    &target,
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
                target: target.clone(),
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
        if destroy_on_error && created {
            if let Err(del_err) = delete_machine_best_effort(ctx, &client, &target) {
                let _ = writeln_err(
                    ctx,
                    &format!(
                        "warning: failed to clean up sandbox {target} after initial setup failure: {}",
                        del_err.message
                    ),
                );
            }
        } else {
            let _ = writeln_err(
                ctx,
                &format!(
                    "warning: preserving sandbox {target} after initial setup failure; re-run `sw dev up` to reuse it or `sw machine destroy {target}` to remove it"
                ),
            );
        }
        return Err(err);
    }

    emit_structured_or(ctx, &payload, |ctx| writeln_out(ctx, &target))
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
        .unwrap_or_else(|| worktree_dev_repo_dir(&git.repo_root));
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256};
    use sw_client_cli_core::output::Format;
    use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec};

    use super::*;
    use crate::dev_gc::select_dev_default_provider;
    use crate::dev_state::{
        default_dev_machine_name_for, dev_state_path, load_dev_state, save_dev_state,
        toolchain_fingerprint, worktree_dev_repo_dir,
    };
    use crate::legacy_commands;
    use crate::tests::test_paths;
    use crate::tests_dev::run_with_runner;

    #[derive(Debug)]
    struct TestGitRunner {
        repo_root: PathBuf,
        git_dir: PathBuf,
        head_sha: String,
        ls_files: Vec<u8>,
    }

    impl CommandRunner for TestGitRunner {
        fn run(&self, spec: &CommandSpec) -> CliResult<CommandOutput> {
            let args: Vec<String> = spec
                .args
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            let stdout = if args == ["rev-parse", "--show-toplevel", "--git-dir", "HEAD"] {
                format!(
                    "{}\n{}\n{}\n",
                    self.repo_root.display(),
                    self.git_dir.display(),
                    self.head_sha
                )
                .into_bytes()
            } else if args
                == [
                    "ls-files",
                    "-z",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                ]
            {
                self.ls_files.clone()
            } else {
                Vec::new()
            };
            Ok(CommandOutput {
                code: 0,
                success: true,
                stdout,
                stderr: Vec::new(),
            })
        }

        fn run_interactive(&self, _spec: &CommandSpec) -> CliResult<i32> {
            Ok(0)
        }
    }

    struct TestDaemon {
        paths: sw_client_cli_core::context::DaemonPaths,
        stop: Arc<AtomicBool>,
        captured: Arc<Mutex<Vec<(String, Value)>>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl TestDaemon {
        fn start(dir: &Path, sock: &str, machines: Vec<Value>, fail_cap: Option<&str>) -> Self {
            Self::start_sequence(dir, sock, vec![machines], fail_cap)
        }

        fn start_sequence(
            dir: &Path,
            sock: &str,
            machine_sequence: Vec<Vec<Value>>,
            fail_cap: Option<&str>,
        ) -> Self {
            let paths = test_paths(dir, sock);
            let listener = UnixListener::bind(&paths.socket).expect("bind");
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let captured = Arc::new(Mutex::new(Vec::new()));
            let cap_srv = Arc::clone(&captured);
            let machine_seq = Arc::new(Mutex::new((machine_sequence, 0usize)));
            let machine_seq_srv = Arc::clone(&machine_seq);
            let fail_cap = fail_cap.map(str::to_owned);
            let handle = std::thread::spawn(move || {
                let mut op_seq = 0u32;
                let mut ops: BTreeMap<String, Value> = BTreeMap::new();
                while !stop_srv.load(Ordering::Acquire) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    if stop_srv.load(Ordering::Acquire) {
                        break;
                    }
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_owned();
                    let target = parts.next().unwrap_or("/").to_owned();
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        let t = line.trim_end_matches(['\r', '\n']);
                        if t.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = t.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut req_body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut req_body);
                    }
                    let parsed: Value = serde_json::from_slice(&req_body).unwrap_or(Value::Null);
                    let schema_for = |cap: &str| {
                        json!({
                            "$schema": "https://json-schema.org/draft/2020-12/schema",
                            "$id": format!("sw:{cap}/in"),
                            "type": "object",
                            "properties": {
                                "machine": {"type": "string"},
                                "instance": {"type": "string"},
                                "no_credentials": {"type": "boolean"},
                                "memory_mib": {"type": "integer"},
                                "resource_profile": {"type": "string"},
                                "ttl_seconds": {"type": "integer"},
                                "ttl_mode": {"type": "string"},
                                "reap_action": {"type": "string"},
                                "resource_generation": {"type": "integer"},
                                "force": {"type": "boolean"},
                                "argv": {"type": "array"},
                                "direction": {"type": "string"},
                                "local_path": {"type": "string"},
                                "remote_path": {"type": "string"},
                                "mode": {"type": "integer"},
                                "timeout_seconds": {"type": "integer"},
                                "stdin": {"type": "string"}
                            },
                            "required": ["machine"]
                        })
                    };
                    let digest_of = |schema: &Value| {
                        let bytes = serde_json::to_vec(schema).expect("schema json");
                        format!(
                            "sha256:{}",
                            crate::fs_sync::format_hex(&Sha256::digest(&bytes))
                        )
                    };
                    let caps = [
                        sw_names::MACHINE_CREATE_V1,
                        sw_names::MACHINE_START_V1,
                        sw_names::MACHINE_STOP_V1,
                        sw_names::MACHINE_DELETE_V1,
                        sw_names::MACHINE_TRANSFER_V1,
                        sw_names::MACHINE_EXEC_V1,
                    ];
                    let resp_body = if target.starts_with("/v1/daemon") {
                        serde_json::from_str(include_str!(
                            "../../../contract/samples/kernel-view-daemon.json"
                        ))
                        .expect("daemon fixture")
                    } else if target.contains("/views/registry") {
                        let mut reg: Value = serde_json::from_str(include_str!(
                            "../../../contract/samples/kernel-view-registry.json"
                        ))
                        .expect("registry fixture");
                        let template = reg["rows"][0].clone();
                        let mut rows = Vec::new();
                        for cap in caps {
                            let schema = schema_for(cap);
                            let digest = digest_of(&schema);
                            let mut row = template.clone();
                            row["capability"] = json!(cap);
                            row["effect"] = json!("idempotent_write");
                            row["schema_in"] = json!(digest);
                            row["schema_out"] = json!(digest);
                            rows.push(row);
                        }
                        reg["arguments"] = json!({});
                        reg["rows"] = Value::Array(rows);
                        reg
                    } else if target.starts_with("/v1/schemas/") {
                        let raw = target
                            .trim_start_matches("/v1/schemas/")
                            .replace("%3A", ":")
                            .replace("%3a", ":");
                        let mut found = schema_for(sw_names::MACHINE_CREATE_V1);
                        for cap in caps {
                            let cand = schema_for(cap);
                            if digest_of(&cand) == raw {
                                found = cand;
                                break;
                            }
                        }
                        json!({
                            "contract_version": 9,
                            "digest": raw,
                            "dialect": "https://json-schema.org/draft/2020-12/schema",
                            "schema": found,
                            "limits": {
                                "max_bytes": 65536,
                                "max_depth": 32,
                                "max_validate_ms": 100,
                                "remote_refs": false
                            }
                        })
                    } else if target.contains("/views/machines") {
                        let rows = {
                            let mut guard = machine_seq_srv.lock().expect("lock");
                            let idx = guard.1;
                            let rows = guard.0.get(idx).cloned().unwrap_or_default();
                            if idx + 1 < guard.0.len() {
                                guard.1 = idx + 1;
                            }
                            rows
                        };
                        json!({
                            "contract_version": 9, "view": "machines",
                            "cursor": "dmn_00000000000000000000000001:1:1",
                            "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                            "arguments": {}, "budget": {"bytes": 16384},
                            "contradictions": [], "coverage": [],
                            "rows": rows, "omissions": {"rows": 0}
                        })
                    } else if target.contains("/views/") {
                        json!({
                            "contract_version": 9, "view": "other",
                            "cursor": "dmn_00000000000000000000000001:1:1",
                            "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                            "arguments": {}, "budget": {"bytes": 16384},
                            "contradictions": [], "coverage": [],
                            "rows": [], "omissions": {"rows": 0}
                        })
                    } else if method == "POST" && target == "/v1/intents" {
                        op_seq += 1;
                        let op_id = format!("op_01M6GZ0NM81S1D9JQ8GS4GHR{op_seq:02}");
                        let cap = parsed
                            .get("capability")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let key = parsed
                            .get("key")
                            .and_then(Value::as_str)
                            .unwrap_or("cli-key")
                            .to_owned();
                        let args_val = parsed.get("arguments").cloned().unwrap_or(Value::Null);
                        cap_srv
                            .lock()
                            .expect("lock")
                            .push((cap.clone(), args_val.clone()));
                        if fail_cap.as_deref() == Some(cap.as_str()) {
                            let err_body = json!({
                                "contract_version": 9,
                                "error": {
                                    "code": "failed",
                                    "reason": "SW_MOCK_FAILED",
                                    "message": format!("injected failure for {cap}")
                                }
                            })
                            .to_string();
                            let resp = format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                                err_body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            continue;
                        }
                        let mut rec: Value = serde_json::from_str(include_str!(
                            "../../../contract/samples/kernel-operation-start-settled.json"
                        ))
                        .expect("op fixture");
                        rec["id"] = json!(op_id);
                        rec["capability"] = json!(cap);
                        rec["arguments"] = args_val;
                        rec["intent"]["key"] = json!(key);
                        rec["result"] = json!({ "status": 0, "stdout": "ok\n", "stderr": "" });
                        ops.insert(op_id.clone(), rec.clone());
                        let text = rec.to_string();
                        let resp = format!(
                            "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nSw-Intent-Outcome: new\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                            text.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        continue;
                    } else if method == "GET" && target.starts_with("/v1/operations/") {
                        let id = target
                            .split('?')
                            .next()
                            .unwrap_or(&target)
                            .trim_start_matches("/v1/operations/");
                        ops.get(id).cloned().unwrap_or_else(
                            || json!({ "contract_version": 9, "id": id, "state": "succeeded" }),
                        )
                    } else {
                        json!({})
                    };
                    let text = resp_body.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                        text.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            });
            Self {
                paths,
                stop,
                captured,
                handle: Some(handle),
            }
        }

        fn captured_intents(&self) -> Vec<(String, Value)> {
            self.captured.lock().expect("lock").clone()
        }
    }

    impl Drop for TestDaemon {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = UnixStream::connect(&self.paths.socket);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn git_setup(dir: &Path) -> PathBuf {
        let git_dir = dir.join(".git");
        std::fs::create_dir_all(&git_dir).expect("mkdir .git");
        git_dir
    }

    #[test]
    fn dev_up_defaults_to_reuse_and_two_hour_ttl_with_worktree_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = git_setup(dir.path());
        let runner = Arc::new(TestGitRunner {
            repo_root: dir.path().to_path_buf(),
            git_dir: git_dir.clone(),
            head_sha: "abc123".to_owned(),
            ls_files: Vec::new(),
        });
        let srv = TestDaemon::start(dir.path(), "up.sock", Vec::new(), None);
        let (res, out, _) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "up", "--provider", "boat-dev"],
            srv.paths.clone(),
            Format::Json,
            runner,
            &[],
            false,
        );
        assert!(res.is_ok(), "dev up failed: {res:?}");
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["reuse"], true);
        assert_eq!(payload["ttl"], "2h");
        assert_eq!(payload["ttl_seconds"], 7200);
        let intents = srv.captured_intents();
        assert_eq!(intents[0].0, sw_names::MACHINE_CREATE_V1);
        assert_eq!(intents[0].1["ttl_seconds"], 7200);
        assert_eq!(intents[0].1["ttl_mode"], "sliding");
        assert_eq!(intents[0].1["reap_action"], "delete");
        let (st, bound) = load_dev_state(&dev_state_path(&git_dir)).expect("state");
        assert!(bound);
        assert_eq!(st.repo_dir, worktree_dev_repo_dir(dir.path()));
        assert_ne!(worktree_dev_repo_dir(dir.path()), "~/workspace/repo");
    }

    #[test]
    fn dev_up_omits_no_credentials_by_default_and_passes_it_with_flag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = git_setup(dir.path());
        let make_runner = || {
            Arc::new(TestGitRunner {
                repo_root: dir.path().to_path_buf(),
                git_dir: git_dir.clone(),
                head_sha: "abc123".to_owned(),
                ls_files: Vec::new(),
            })
        };

        let srv_default = TestDaemon::start(dir.path(), "creds-default.sock", Vec::new(), None);
        let (res, _, _) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "up", "--provider", "local"],
            srv_default.paths.clone(),
            Format::Json,
            make_runner(),
            &[],
            false,
        );
        assert!(res.is_ok(), "default dev up failed: {res:?}");
        let intents = srv_default.captured_intents();
        assert_eq!(intents[0].0, sw_names::MACHINE_CREATE_V1);
        assert!(
            intents[0].1.get("no_credentials").is_none(),
            "default sw dev up must omit no_credentials in machine.create.v1 args: {:?}",
            intents[0].1
        );

        let srv_flag = TestDaemon::start(dir.path(), "nocreds.sock", Vec::new(), None);
        let (res, _, _) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "up", "--provider", "local", "--no-credentials"],
            srv_flag.paths.clone(),
            Format::Json,
            make_runner(),
            &[],
            false,
        );
        assert!(res.is_ok(), "dev up --no-credentials failed: {res:?}");
        let intents = srv_flag.captured_intents();
        assert_eq!(intents[0].0, sw_names::MACHINE_CREATE_V1);
        assert_eq!(
            intents[0].1["no_credentials"],
            Value::Bool(true),
            "sw dev up --no-credentials must pass no_credentials: true in machine.create.v1 args: {:?}",
            intents[0].1
        );
    }

    #[test]
    fn dev_up_reuses_existing_fingerprint_machine_without_creating() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = git_setup(dir.path());
        let fp = toolchain_fingerprint(dir.path());
        let name = default_dev_machine_name_for(dir.path(), &git_dir, &fp);
        let machine = format!("boat-dev/{name}");
        let rows = vec![json!({
            "current": {
                "machine": machine,
                "provider_instance": "boat-dev",
                "observed": "running",
                "host": "local",
                "resource": { "id": "res_1", "generation": 1 },
                "fleet": { "name": name, "provider": "boat", "state": "running" }
            },
            "owner": "local",
            "source": "local"
        })];
        let runner = Arc::new(TestGitRunner {
            repo_root: dir.path().to_path_buf(),
            git_dir: git_dir.clone(),
            head_sha: "abc123".to_owned(),
            ls_files: Vec::new(),
        });
        let srv = TestDaemon::start(dir.path(), "reuse.sock", rows, None);
        let (res, _, _) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "up", "--provider", "boat-dev"],
            srv.paths.clone(),
            Format::Json,
            runner,
            &[],
            false,
        );
        assert!(res.is_ok(), "dev up reuse failed: {res:?}");
        assert!(
            srv.captured_intents().is_empty(),
            "reuse must not create or start a running sandbox: {:?}",
            srv.captured_intents()
        );
    }

    #[test]
    fn dev_up_reuse_waits_for_moving_sandbox_before_sync() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = git_setup(dir.path());
        std::fs::write(dir.path().join("hello.txt"), "hello\n").expect("write");
        let fp = toolchain_fingerprint(dir.path());
        let name = default_dev_machine_name_for(dir.path(), &git_dir, &fp);
        let machine = format!("boat-dev/{name}");
        let row = |observed: &str| {
            json!({
                "current": {
                    "machine": machine,
                    "provider_instance": "boat-dev",
                    "observed": observed,
                    "host": "local",
                    "resource": { "id": "res_1", "generation": 1 },
                    "fleet": { "name": name, "provider": "boat", "state": observed }
                },
                "owner": "local",
                "source": "local"
            })
        };
        let runner = Arc::new(TestGitRunner {
            repo_root: dir.path().to_path_buf(),
            git_dir: git_dir.clone(),
            head_sha: "abc123".to_owned(),
            ls_files: b"hello.txt\0".to_vec(),
        });
        let srv = TestDaemon::start_sequence(
            dir.path(),
            "moving.sock",
            vec![vec![row("moving")], vec![row("running")]],
            None,
        );
        let (res, out, _) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "up", "--provider", "boat-dev"],
            srv.paths.clone(),
            Format::Json,
            runner,
            &[],
            false,
        );
        assert!(res.is_ok(), "dev up reuse moving failed: {res:?}");
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["target"], machine);
        let intents = srv.captured_intents();
        assert!(
            intents
                .iter()
                .all(|(cap, _)| cap != sw_names::MACHINE_CREATE_V1),
            "moving reuse must not create: {intents:?}"
        );
        assert!(
            intents
                .iter()
                .all(|(cap, _)| cap != sw_names::MACHINE_START_V1),
            "moving reuse must wait instead of starting: {intents:?}"
        );
        assert!(
            intents
                .iter()
                .any(|(cap, _)| cap == sw_names::MACHINE_TRANSFER_V1),
            "initial sync should run after settling to running: {intents:?}"
        );
    }

    #[test]
    fn dev_up_reuse_starts_stopped_sandbox_and_waits_until_running() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = git_setup(dir.path());
        let fp = toolchain_fingerprint(dir.path());
        let name = default_dev_machine_name_for(dir.path(), &git_dir, &fp);
        let machine = format!("boat-dev/{name}");
        let row = |observed: &str| {
            json!({
                "current": {
                    "machine": machine,
                    "provider_instance": "boat-dev",
                    "observed": observed,
                    "host": "local",
                    "resource": { "id": "res_1", "generation": 1 },
                    "fleet": { "name": name, "provider": "boat", "state": observed }
                },
                "owner": "local",
                "source": "local"
            })
        };
        let runner = Arc::new(TestGitRunner {
            repo_root: dir.path().to_path_buf(),
            git_dir: git_dir.clone(),
            head_sha: "abc123".to_owned(),
            ls_files: Vec::new(),
        });
        let srv = TestDaemon::start_sequence(
            dir.path(),
            "stopped.sock",
            vec![
                vec![row("stopped")],
                vec![row("starting")],
                vec![row("running")],
            ],
            None,
        );
        let (res, _, _) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "up", "--provider", "boat-dev"],
            srv.paths.clone(),
            Format::Json,
            runner,
            &[],
            false,
        );
        assert!(res.is_ok(), "dev up reuse stopped failed: {res:?}");
        let intents = srv.captured_intents();
        assert!(
            intents
                .iter()
                .any(|(cap, _)| cap == sw_names::MACHINE_START_V1),
            "stopped reuse must start the sandbox: {intents:?}"
        );
    }

    #[test]
    fn dev_up_preserves_sandbox_on_sync_failure_unless_destroy_on_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = git_setup(dir.path());
        std::fs::write(dir.path().join("hello.txt"), "hello\n").expect("write");
        let make_runner = || {
            Arc::new(TestGitRunner {
                repo_root: dir.path().to_path_buf(),
                git_dir: git_dir.clone(),
                head_sha: "abc123".to_owned(),
                ls_files: b"hello.txt\0".to_vec(),
            })
        };

        let srv = TestDaemon::start(
            dir.path(),
            "fail.sock",
            Vec::new(),
            Some(sw_names::MACHINE_TRANSFER_V1),
        );
        let (res, _, stderr) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "up", "--provider", "boat-dev"],
            srv.paths.clone(),
            Format::Json,
            make_runner(),
            &[],
            false,
        );
        assert!(res.is_err(), "sync failure must fail dev up");
        assert!(
            stderr.contains("preserving sandbox"),
            "expected preservation note: {stderr}"
        );
        let intents = srv.captured_intents();
        assert!(
            intents
                .iter()
                .any(|(cap, _)| cap == sw_names::MACHINE_CREATE_V1)
        );
        assert!(
            intents
                .iter()
                .all(|(cap, _)| cap != sw_names::MACHINE_DELETE_V1),
            "sync failure must not delete by default: {intents:?}"
        );

        let srv2 = TestDaemon::start(
            dir.path(),
            "fail2.sock",
            Vec::new(),
            Some(sw_names::MACHINE_TRANSFER_V1),
        );
        let (res2, _, _) = run_with_runner(
            legacy_commands(),
            &[
                "sw",
                "dev",
                "up",
                "--provider",
                "boat-dev",
                "--destroy-on-error",
            ],
            srv2.paths.clone(),
            Format::Json,
            make_runner(),
            &[],
            false,
        );
        assert!(res2.is_err(), "sync failure must still fail");
        let intents2 = srv2.captured_intents();
        assert!(
            intents2
                .iter()
                .any(|(cap, _)| cap == sw_names::MACHINE_DELETE_V1),
            "--destroy-on-error must destroy the new sandbox: {intents2:?}"
        );
    }

    #[test]
    fn dev_down_releases_by_default_and_destroys_only_with_flag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = git_setup(dir.path());
        let runner = || {
            Arc::new(TestGitRunner {
                repo_root: dir.path().to_path_buf(),
                git_dir: git_dir.clone(),
                head_sha: "abc123".to_owned(),
                ls_files: Vec::new(),
            })
        };
        let state = DevState {
            target: "boat-dev/rdev-demo".to_owned(),
            repo_dir: "~/workspace/demo".to_owned(),
            base_sha: "abc123".to_owned(),
            worktree_path: dir.path().display().to_string(),
        };
        let machine_row = json!({
            "current": {
                "machine": "boat-dev/rdev-demo",
                "provider_instance": "boat-dev",
                "observed": "running",
                "host": "local",
                "resource": { "id": "res_1", "generation": 1 },
                "fleet": { "name": "rdev-demo", "provider": "boat", "state": "running" }
            },
            "owner": "local",
            "source": "local"
        });

        save_dev_state(&dev_state_path(&git_dir), &state).expect("save state");
        let srv = TestDaemon::start(dir.path(), "down.sock", vec![machine_row.clone()], None);
        let (res, out, _) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "down"],
            srv.paths.clone(),
            Format::Json,
            runner(),
            &[],
            false,
        );
        assert!(res.is_ok(), "dev down release failed: {res:?}");
        let payload: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(payload["action"], "released");
        assert_eq!(payload["released"], true);
        assert_eq!(payload["destroyed"], false);
        let intents = srv.captured_intents();
        assert!(
            intents
                .iter()
                .any(|(cap, _)| cap == sw_names::MACHINE_STOP_V1),
            "release should stop the running sandbox: {intents:?}"
        );
        assert!(
            intents
                .iter()
                .all(|(cap, _)| cap != sw_names::MACHINE_DELETE_V1),
            "default dev down must not destroy: {intents:?}"
        );
        assert!(!dev_state_path(&git_dir).exists());

        save_dev_state(&dev_state_path(&git_dir), &state).expect("save state 2");
        let srv2 = TestDaemon::start(dir.path(), "down2.sock", vec![machine_row], None);
        let (res2, out2, _) = run_with_runner(
            legacy_commands(),
            &["sw", "dev", "down", "--destroy"],
            srv2.paths.clone(),
            Format::Json,
            runner(),
            &[],
            false,
        );
        assert!(res2.is_ok(), "dev down destroy failed: {res2:?}");
        let payload2: Value = serde_json::from_str(&out2).expect("json");
        assert_eq!(payload2["action"], "destroyed");
        assert_eq!(payload2["destroyed"], true);
        let intents2 = srv2.captured_intents();
        assert!(
            intents2
                .iter()
                .any(|(cap, _)| cap == sw_names::MACHINE_DELETE_V1),
            "--destroy must delete: {intents2:?}"
        );
        assert!(!dev_state_path(&git_dir).exists());
    }

    #[test]
    fn dev_default_provider_skips_exhausted_starts_day() {
        let row = |instance: &str, starts_day: Value| {
            json!({
                "instance": instance,
                "kind": "boat",
                "health": "ok",
                "economics": {
                    "billing_model": "included_pool",
                    "allowance": {
                        "included_remaining_usd": 10.0,
                        "included_total_usd": 20.0
                    },
                    "quotas": {
                        "can_start": true,
                        "starts_day": starts_day
                    },
                    "tiers": [{"running_usd_per_hour": 0.04}]
                }
            })
        };
        let rows = vec![
            row("boat-dev", json!({"used": 200, "limit": 200})),
            row("exe-dev", json!({"used": 5, "limit": 200})),
        ];
        assert_eq!(select_dev_default_provider(&rows), "exe-dev");

        let remaining_zero = vec![
            row("boat-dev", json!({"used": 0, "limit": 200, "remaining": 0})),
            row("exe-dev", json!({"used": 5, "limit": 200})),
        ];
        assert_eq!(select_dev_default_provider(&remaining_zero), "exe-dev");

        let healthy = vec![
            row("boat-dev", json!({"used": 10, "limit": 200})),
            row("exe-dev", json!({"used": 5, "limit": 200})),
        ];
        assert_eq!(select_dev_default_provider(&healthy), "boat-dev");
    }
}
