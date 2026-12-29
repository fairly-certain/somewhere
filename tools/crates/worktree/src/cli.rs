//! Go `flag`-compatible CLI entrypoint for `sw-worktree`.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;
use sw_tools_core::git::git_stdout;
use sw_tools_core::time::now_utc;

use crate::WorktreeError;
use crate::budget::{
    DEFAULT_INCREMENTAL_DAYS, DEFAULT_PRIMARY_TARGET_BUDGET_GIB, DEFAULT_TARGET_BUDGET_GIB,
    DEFAULT_TOTAL_TARGET_BUDGET_GIB,
};
use crate::caches::{DEFAULT_GO_CACHE_BUDGET_GIB, DEFAULT_GO_MOD_CACHE_BUDGET_GIB};
use crate::flags::{
    USAGE, dash, gib, parse_bool_flag, parse_flags, parse_i64_flag, parse_u64_flag, size,
    take_value, write_tab_table,
};
use crate::list::list;
use crate::prune::{PruneOptions, prune_with_partial};
use crate::remove::remove;
use crate::sccache::{sccache_server_state_env, sccache_warning};
use crate::usercargo::{SccacheSetupRequest, sccache_status, setup_sccache, unset_sccache};
use crate::worktree::{AddRequest, Env, GIB, add};

const ERR_SCCACHE_NOT_SET_UP: &str = "sccache is not the usable rustc wrapper of every build";

/// Runs the `sw-worktree` CLI using the host environment and current clock.
pub fn run_cli(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, WorktreeError> {
    let dir =
        std::env::current_dir().map_err(|e| WorktreeError::Message(format!("getcwd: {e}")))?;
    let env = Env::host(dir);
    let now = now_utc();
    run_with_env(args, &env, now, out, err)?;
    Ok(0)
}

/// Runs the `sw-worktree` CLI with caller-supplied [`Env`] and reference time `now`.
pub fn run_with_env(
    args: &[String],
    env: &Env,
    now: Timestamp,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), WorktreeError> {
    let Some((subcmd, rest)) = args.split_first() else {
        return Err(WorktreeError::Message(USAGE.to_owned()));
    };
    match subcmd.as_str() {
        "add" => cmd_add(rest, env, out),
        "sccache-setup" => cmd_sccache_setup(rest, env, now, out, false),
        "sccache-unset" => cmd_sccache_setup(rest, env, now, out, true),
        "sccache-check" => cmd_sccache_check(rest, env, out),
        "remove" => cmd_remove(rest, env, out),
        "list" => cmd_list(rest, env, out, err),
        "prune" => cmd_prune(rest, env, now, out),
        _ => Err(WorktreeError::Message(USAGE.to_owned())),
    }
}

fn cmd_add(args: &[String], env: &Env, out: &mut dyn Write) -> Result<(), WorktreeError> {
    let mut lane = String::new();
    let mut name = String::new();
    let mut adopt: Option<String> = None;
    let mut remote = false;
    let mut min_free: Option<u64> = None;
    let mut reserve: Option<u64> = None;

    parse_flags("add", args, 0, |flag, val| match flag {
        "lane" => {
            lane = take_value(flag, val)?;
            Ok(true)
        }
        "name" => {
            name = take_value(flag, val)?;
            Ok(true)
        }
        "adopt" => {
            adopt = Some(take_value(flag, val)?);
            Ok(true)
        }
        "remote" => {
            remote = parse_bool_flag(val)?;
            Ok(true)
        }
        "min-free-gb" => {
            min_free = Some(parse_u64_flag(flag, val)?);
            Ok(true)
        }
        "reserve-gb" => {
            reserve = Some(parse_u64_flag(flag, val)?);
            Ok(true)
        }
        _ => Ok(false),
    })?;

    let req = AddRequest {
        lane,
        name,
        adopt,
        remote,
        min_free_gib: min_free,
        reserve_gib: reserve,
    };
    let added = add(env, &req, out)?;
    let _ = writeln!(out, "path:   {}", added.path.display());
    let _ = writeln!(out, "branch: {}", added.branch);
    let _ = writeln!(out, "from:   {}", added.commit);
    let _ = writeln!(out, "lane:   {}", added.lane);
    if added.adopted {
        let _ = writeln!(out, "adopted: remove keeps this branch unless --force");
    }
    if added.remote && reserve.is_none_or(|r| r == 0) {
        let _ = writeln!(
            out,
            "cargo:  remote sandbox builds (--remote; 0 GiB local target reserve)"
        );
    } else {
        let _ = writeln!(
            out,
            "cargo:  the worktree builds into its own {}/target",
            added.path.display()
        );
    }
    let _ = writeln!(out, "{}", added.sccache);
    Ok(())
}

fn cmd_sccache_setup(
    args: &[String],
    env: &Env,
    now: Timestamp,
    out: &mut dyn Write,
    is_unset: bool,
) -> Result<(), WorktreeError> {
    let subcmd = if is_unset {
        "sccache-unset"
    } else {
        "sccache-setup"
    };
    let mut dry_run = false;
    parse_flags(subcmd, args, 0, |flag, val| match flag {
        "dry-run" => {
            dry_run = parse_bool_flag(val)?;
            Ok(true)
        }
        _ => Ok(false),
    })?;
    let req = SccacheSetupRequest {
        dry_run,
        cargo_home: env.cargo_home.clone(),
        now,
    };
    if is_unset {
        unset_sccache(env, &req, out)
    } else {
        setup_sccache(env, &req, out)
    }
}

fn cmd_sccache_check(args: &[String], env: &Env, out: &mut dyn Write) -> Result<(), WorktreeError> {
    parse_flags("sccache-check", args, 0, |_, _| Ok(false))?;
    let (line, ok) = sccache_status(env, &env.cargo_home)?;
    let _ = writeln!(out, "{line}");
    if !ok {
        return Err(WorktreeError::Message(ERR_SCCACHE_NOT_SET_UP.to_owned()));
    }
    let state = sccache_server_state_env(env);
    if !state.is_empty() {
        let _ = writeln!(out, "{state}");
    }
    Ok(())
}

fn cmd_remove(args: &[String], env: &Env, out: &mut dyn Write) -> Result<(), WorktreeError> {
    let mut force = false;
    let positionals = parse_flags("remove", args, 1, |flag, val| match flag {
        "force" => {
            force = parse_bool_flag(val)?;
            Ok(true)
        }
        _ => Ok(false),
    })?;
    remove(env, &positionals[0], force, out)
}

fn cmd_list(
    args: &[String],
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), WorktreeError> {
    let mut as_json = false;
    parse_flags("list", args, 0, |flag, val| match flag {
        "json" => {
            as_json = parse_bool_flag(val)?;
            Ok(true)
        }
        _ => Ok(false),
    })?;
    let rows = list(env)?;
    if let Ok(common_str) = git_stdout(
        &env.dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    ) {
        let common = Path::new(&common_str);
        if let Some(primary) = common.parent()
            && let Ok(bad) = sw_lane::unsafe_config(primary, &sw_lane::primary_hooks(common))
        {
            for b in bad {
                let _ = writeln!(
                    err,
                    "worktree-list: warning: the merge queue refuses to run with {b}"
                );
            }
        }
    }
    if as_json {
        serde_json::to_writer_pretty(&mut *out, &rows)
            .map_err(|e| WorktreeError::Message(format!("encode json: {e}")))?;
        let _ = writeln!(out);
        return Ok(());
    }
    let mut table: Vec<Vec<String>> = Vec::with_capacity(rows.len() + 1);
    table.push(
        [
            "NAME",
            "BRANCH",
            "LANE",
            "AHEAD",
            "BEHIND",
            "STATE",
            "DISK",
            "TARGET",
            "HOOK CACHE",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect(),
    );
    for r in &rows {
        let state = if r.missing {
            "missing"
        } else if r.dirty {
            "dirty"
        } else {
            "clean"
        };
        table.push(vec![
            r.name.clone(),
            dash(&r.branch).to_owned(),
            dash(&r.lane).to_owned(),
            r.ahead.to_string(),
            r.behind.to_string(),
            state.to_owned(),
            size(r.bytes),
            size(r.target_bytes),
            size(r.hook_cache_bytes),
        ]);
    }
    write_tab_table(out, &table);
    let warning = sccache_warning(env)?;
    if !warning.is_empty() {
        let _ = writeln!(out, "{warning}");
    }
    Ok(())
}

fn cmd_prune(
    args: &[String],
    env: &Env,
    now: Timestamp,
    out: &mut dyn Write,
) -> Result<(), WorktreeError> {
    let mut dry_run = false;
    let mut legacy = false;
    let mut older_than: i64 = 0;
    let mut budget = DEFAULT_TARGET_BUDGET_GIB;
    let mut primary_budget = DEFAULT_PRIMARY_TARGET_BUDGET_GIB;
    let mut total_budget = DEFAULT_TOTAL_TARGET_BUDGET_GIB;
    let mut days = DEFAULT_INCREMENTAL_DAYS;
    let mut go_budget = DEFAULT_GO_CACHE_BUDGET_GIB;
    let mut go_mod_budget = DEFAULT_GO_MOD_CACHE_BUDGET_GIB;
    let mut docker = true;

    parse_flags("prune", args, 0, |flag, val| match flag {
        "dry-run" => {
            dry_run = parse_bool_flag(val)?;
            Ok(true)
        }
        "legacy" => {
            legacy = parse_bool_flag(val)?;
            Ok(true)
        }
        "older-than" => {
            older_than = parse_i64_flag(flag, val)?;
            Ok(true)
        }
        "target-budget-gb" => {
            budget = parse_u64_flag(flag, val)?;
            Ok(true)
        }
        "primary-target-budget-gb" => {
            primary_budget = parse_u64_flag(flag, val)?;
            Ok(true)
        }
        "total-target-budget-gb" => {
            total_budget = parse_u64_flag(flag, val)?;
            Ok(true)
        }
        "incremental-days" => {
            days = parse_u64_flag(flag, val)?;
            Ok(true)
        }
        "go-cache-budget-gb" => {
            go_budget = parse_u64_flag(flag, val)?;
            Ok(true)
        }
        "go-mod-cache-budget-gb" => {
            go_mod_budget = parse_u64_flag(flag, val)?;
            Ok(true)
        }
        "docker-volumes" => {
            docker = parse_bool_flag(val)?;
            Ok(true)
        }
        _ => Ok(false),
    })?;

    if legacy != (older_than != 0) || !(0..=3650).contains(&older_than) {
        return Err(WorktreeError::Message(format!(
            "--legacy and --older-than DAYS, from 1 to 3650, go together; {USAGE}"
        )));
    }
    for (flag_name, gb) in [
        ("--target-budget-gb", budget),
        ("--primary-target-budget-gb", primary_budget),
        ("--total-target-budget-gb", total_budget),
        ("--go-cache-budget-gb", go_budget),
        ("--go-mod-cache-budget-gb", go_mod_budget),
    ] {
        if gb > (1u64 << 20) {
            return Err(WorktreeError::Message(format!(
                "{flag_name} {gb} is past any disk; {USAGE}"
            )));
        }
    }
    if days > 3650 {
        return Err(WorktreeError::Message(format!(
            "--incremental-days {days} is past ten years; {USAGE}"
        )));
    }
    let opts = PruneOptions {
        dry_run,
        now: Some(now),
        legacy_older_than: (older_than > 0)
            .then(|| Duration::from_secs(older_than as u64 * 24 * 3600)),
        target_budget: (budget * GIB) as i64,
        primary_target_budget: (primary_budget * GIB) as i64,
        total_target_budget: (total_budget * GIB) as i64,
        go_cache_budget: (go_budget * GIB) as i64,
        go_mod_cache_budget: (go_mod_budget * GIB) as i64,
        incremental_age: (days > 0).then(|| Duration::from_secs(days * 24 * 3600)),
        docker_volumes: docker,
    };
    let (result, err) = prune_with_partial(env, &opts, out);
    write_prune_report(
        out,
        &result,
        dry_run,
        days,
        budget,
        primary_budget,
        go_budget,
        go_mod_budget,
    );
    match err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn write_prune_report(
    out: &mut dyn Write,
    result: &crate::prune::PruneResult,
    dry_run: bool,
    days: u64,
    budget: u64,
    primary_budget: u64,
    go_budget: u64,
    go_mod_budget: u64,
) {
    let verb = if dry_run { "would remove" } else { "removed" };
    for p in &result.removed {
        let _ = writeln!(out, "{verb} {}", p.display());
    }
    let _ = writeln!(
        out,
        "{verb} {} entries, {}",
        result.removed.len(),
        size(result.bytes)
    );
    if result.legacy_kept > 0 {
        let _ = writeln!(
            out,
            "kept {} hook cache entries with no owner file, {}, which may belong to another clone; --legacy --older-than DAYS removes the old ones",
            result.legacy_kept,
            size(result.legacy_bytes)
        );
    }
    for p in &result.push_trees_kept {
        let _ = writeln!(
            out,
            "kept pre-push worktree {}: a pre-push hook is running",
            p.display()
        );
    }
    for a in &result.aged {
        if a.locked {
            let _ = writeln!(
                out,
                "kept {} incremental crate folders of {} unused for {days} days: a Cargo holds its lock",
                a.folders,
                a.target.display()
            );
        } else {
            let _ = writeln!(
                out,
                "{verb} {} incremental crate folders of {} unused for {days} days, {}",
                a.folders,
                a.target.display(),
                gib(a.freed)
            );
        }
    }
    if let Some(t) = &result.primary {
        match t.action.as_str() {
            "locked" => {
                let _ = writeln!(
                    out,
                    "kept the primary checkout's {}, {}, over its budget of {primary_budget} GiB: a Cargo holds its lock",
                    t.target.display(),
                    gib(t.bytes)
                );
            }
            "incremental" => {
                let _ = writeln!(
                    out,
                    "{verb} {}/debug/incremental, {} of {}, over the primary checkout's budget of {primary_budget} GiB",
                    t.target.display(),
                    gib(t.freed),
                    gib(t.bytes)
                );
            }
            _ => {
                let _ = writeln!(
                    out,
                    "{verb} {}/debug, {} of {}, over the primary checkout's budget of {primary_budget} GiB with its incremental folder gone",
                    t.target.display(),
                    gib(t.freed),
                    gib(t.bytes)
                );
            }
        }
    }
    for t in &result.targets {
        match t.action.as_str() {
            "locked" => {
                let _ = writeln!(
                    out,
                    "kept {}, {}, over the budget of {budget} GiB: a Cargo holds its lock",
                    t.target.display(),
                    size(t.bytes)
                );
            }
            "incremental" => {
                let _ = writeln!(
                    out,
                    "{verb} {}/debug/incremental, {} of {}, over the budget of {budget} GiB",
                    t.target.display(),
                    size(t.freed),
                    size(t.bytes)
                );
            }
            _ => {
                let _ = writeln!(
                    out,
                    "{verb} {}, {}, over the budget of {budget} GiB with its incremental folder gone",
                    t.target.display(),
                    size(t.bytes)
                );
            }
        }
    }
    if let Some(g) = &result.go_cache {
        if !g.cleaned {
            let _ = writeln!(
                out,
                "go build cache {}: {}, under the budget of {go_budget} GiB",
                g.dir.display(),
                gib(g.bytes)
            );
        } else if dry_run {
            let _ = writeln!(
                out,
                "would run go clean -cache: {} holds {}, over the budget of {go_budget} GiB",
                g.dir.display(),
                gib(g.bytes)
            );
        } else {
            let _ = writeln!(
                out,
                "ran go clean -cache: {} held {}, over the budget of {go_budget} GiB; freed {}",
                g.dir.display(),
                gib(g.bytes),
                gib(g.freed)
            );
        }
    }
    if let Some(m) = &result.go_mod_cache {
        if !m.cleaned {
            let _ = writeln!(
                out,
                "go module cache {}: {}, under the budget of {go_mod_budget} GiB",
                m.dir.display(),
                gib(m.bytes)
            );
        } else if dry_run {
            let _ = writeln!(
                out,
                "would run go clean -modcache: {} holds {}, over the budget of {go_mod_budget} GiB",
                m.dir.display(),
                gib(m.bytes)
            );
        } else {
            let _ = writeln!(
                out,
                "ran go clean -modcache: {} held {}, over the budget of {go_mod_budget} GiB; freed {}",
                m.dir.display(),
                gib(m.bytes),
                gib(m.freed)
            );
        }
    }
    if let Some(d) = &result.docker {
        if !d.skipped.is_empty() {
            let _ = writeln!(out, "docker volumes: left alone: {}", d.skipped);
        } else if !d.reclaimed.is_empty() {
            let _ = writeln!(
                out,
                "{verb} {} anonymous Docker volumes that no container uses, {}",
                d.volumes, d.reclaimed
            );
        } else {
            let _ = writeln!(
                out,
                "{verb} {} anonymous Docker volumes that no container uses",
                d.volumes
            );
        }
    }
    if let Some(removed) = &result.sccache_removed {
        let _ = writeln!(out, "{verb} {}: {}", removed.display(), result.sccache_why);
    }
    for b in &result.lane_branches {
        let _ = writeln!(out, "lane branch {b} has no worktree; not deleted");
    }
}
