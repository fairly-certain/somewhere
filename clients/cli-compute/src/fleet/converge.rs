//! `fleet converge`, `quarantine`, `decisions`, `approve`, `deny`, `snooze`, `upgrade`.

use std::io::Write;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::daemon::core_err_to_cli;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::shorthand::parse_go_duration;
use sw_client_cli_core::table::HumanTable;
use sw_client_core::fleet_convergence::{
    FleetConvergenceTree, approve_intent_body, deny_intent_body, snooze_intent_body,
};

use crate::helpers::{
    key_arg, no_wait_arg, open_daemon, render_operation_outcome, submit_intent_cmd, write_line,
    write_structured,
};

pub(crate) fn converge_command() -> Command {
    Command::new("converge")
        .about("Converge fleet hosts, gateways, bundles, sandboxes, and clients, or inspect the convergence tree")
        .arg(Arg::new("version").long("version"))
        .arg(Arg::new("channel").long("channel"))
        .arg(Arg::new("manifest").long("manifest"))
        .arg(Arg::new("signature").long("signature"))
        .arg(Arg::new("canary-host").long("canary-host"))
        .arg(Arg::new("sandboxes").long("sandboxes").action(ArgAction::Append))
        .arg(Arg::new("batch-size").long("batch-size").value_parser(clap::value_parser!(usize)))
        .arg(Arg::new("include-sleeping").long("include-sleeping").action(ArgAction::SetTrue))
        .arg(Arg::new("max-concurrent").long("max-concurrent").value_parser(clap::value_parser!(usize)))
        .arg(Arg::new("dry-run").long("dry-run").action(ArgAction::SetTrue))
        .arg(Arg::new("allow-quarantined").long("allow-quarantined").action(ArgAction::SetTrue))
        .arg(Arg::new("defer-offline").long("defer-offline").action(ArgAction::SetTrue))
        .arg(Arg::new("tree").long("tree").action(ArgAction::SetTrue))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn quarantine_command() -> Command {
    Command::new("quarantine")
        .about("Quarantine or lift quarantine for a release version")
        .arg(Arg::new("version").required(true))
        .arg(Arg::new("digest").long("digest"))
        .arg(Arg::new("reason").long("reason"))
        .arg(Arg::new("lift").long("lift").action(ArgAction::SetTrue))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn decisions_command() -> Command {
    Command::new("decisions")
        .about("List pending cross-device decisions excluding actively snoozed operations")
}

pub(crate) fn approve_command() -> Command {
    Command::new("approve")
        .about("Approve a pending cross-device decision on an Operation")
        .arg(Arg::new("operation-id").required(true))
        .arg(Arg::new("always").long("always").action(ArgAction::SetTrue))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn deny_command() -> Command {
    Command::new("deny")
        .about("Reject a pending cross-device decision on an Operation")
        .arg(Arg::new("operation-id").required(true))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn snooze_command() -> Command {
    Command::new("snooze")
        .about("Snooze a pending cross-device decision across the fleet")
        .arg(Arg::new("operation-id").required(true))
        .arg(Arg::new("for").long("for").default_value("1h"))
        .arg(Arg::new("reason").long("reason"))
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn upgrade_command() -> Command {
    Command::new("upgrade")
        .about("Trigger fleet-wide convergence upgrade to a target version")
        .arg(Arg::new("version").long("version").required(true))
        .arg(Arg::new("channel").long("channel"))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(key_arg())
        .arg(no_wait_arg())
}

pub(crate) fn cmd_converge(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    if sub.get_flag("tree") {
        let client = open_daemon(ctx)?;
        let tree = client
            .core()?
            .fleet_convergence_tree(None)
            .map_err(core_err_to_cli)?;
        if ctx.opts.format.is_structured() {
            return write_structured(ctx, &tree);
        }
        let mut buf = Vec::new();
        render_convergence_tree(&mut buf, &tree, ctx.opts.no_color)
            .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
        return ctx
            .io
            .stdout
            .write_all(&buf)
            .map_err(|e| CliError::new("SW_IO", e.to_string()));
    }

    let version = sub
        .get_one::<String>("version")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::new(
                "SW_CONVERGE_ARGUMENTS",
                "--version is required unless --tree is set",
            )
        })?;
    if let Some(ch) = sub.get_one::<String>("channel").map(|s| s.trim())
        && !matches!(ch, "stable" | "beta" | "canary" | "local")
    {
        return Err(CliError::new(
            "SW_CONVERGE_ARGUMENTS",
            "--channel must be stable, beta, canary, or local",
        ));
    }
    if let Some(bs) = sub.get_one::<usize>("batch-size").copied()
        && !(1..=100).contains(&bs)
    {
        return Err(CliError::new(
            "SW_CONVERGE_ARGUMENTS",
            "--batch-size must be between 1 and 100",
        ));
    }
    if let Some(mc) = sub.get_one::<usize>("max-concurrent").copied()
        && mc < 1
    {
        return Err(CliError::new(
            "SW_CONVERGE_ARGUMENTS",
            "--max-concurrent must be >= 1",
        ));
    }
    let mut args = serde_json::Map::new();
    args.insert("target_version".to_owned(), json!(version));
    for (flag, key) in [
        ("channel", "channel"),
        ("manifest", "manifest_digest"),
        ("canary-host", "canary_host"),
    ] {
        if let Some(v) = sub
            .get_one::<String>(flag)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            args.insert(key.to_owned(), json!(v));
        }
    }
    if let Some(bs) = sub.get_one::<usize>("batch-size").copied() {
        args.insert("batch_size".to_owned(), json!(bs));
    }
    if let Some(mc) = sub.get_one::<usize>("max-concurrent").copied() {
        args.insert("max_concurrent".to_owned(), json!(mc));
    }
    if sub.get_flag("include-sleeping") {
        args.insert("include_sleeping".to_owned(), json!(true));
    }
    if sub.get_flag("defer-offline") {
        args.insert("defer_offline".to_owned(), json!(true));
    }
    let allow_quarantined = sub.get_flag("allow-quarantined");
    if allow_quarantined {
        args.insert("allow_quarantined".to_owned(), json!(true));
    }
    if let Some(sbs) = sub.get_many::<String>("sandboxes") {
        let list: Vec<String> = sbs
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            args.insert("sandboxes".to_owned(), json!(list));
        }
    }
    if sub.get_flag("dry-run") {
        let client = open_daemon(ctx)?;
        let tree = client
            .core()?
            .fleet_convergence_tree(None)
            .map_err(core_err_to_cli)?;
        if !allow_quarantined
            && let Some(q) = tree.quarantines.iter().find(|q| q.version == version)
        {
            return Err(CliError::new(
                "SW_RELEASE_QUARANTINED",
                format!("release {version} is quarantined ({})", q.reason),
            ));
        }
        let plan = json!({
            "dry_run": true,
            "capability": sw_names::FLEET_CONVERGE_V1,
            "target_version": version,
            "arguments": Value::Object(args),
        });
        if ctx.opts.format.is_structured() {
            return write_structured(ctx, &plan);
        }
        return write_line(
            &mut *ctx.io.stdout,
            format!(
                "Dry-run plan for {}: target {version}",
                sw_names::FLEET_CONVERGE_V1
            ),
        );
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::FLEET_CONVERGE_V1,
        &Value::Object(args),
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("converge {version} ({})", op.id),
        )
    })
}

pub(crate) fn cmd_quarantine(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let ver = sub
        .get_one::<String>("version")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::new("SW_UPDATES_ARGUMENTS", "release version cannot be empty"))?;
    let lift = sub.get_flag("lift");
    let reason = match sub
        .get_one::<String>("reason")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(r) => r.to_owned(),
        None if lift => "quarantine lifted".to_owned(),
        None => {
            return Err(CliError::new(
                "SW_UPDATES_ARGUMENTS",
                "--reason is required when quarantining a release",
            ));
        }
    };
    let mut args = serde_json::Map::new();
    args.insert("version".to_owned(), json!(ver));
    args.insert("reason".to_owned(), json!(reason));
    args.insert("clear".to_owned(), json!(lift));
    if let Some(d) = sub
        .get_one::<String>("digest")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        args.insert("manifest_digest".to_owned(), json!(d));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::RELEASE_QUARANTINE_V1,
        &Value::Object(args),
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        let verb = if lift {
            "lifted quarantine"
        } else {
            "quarantined"
        };
        write_line(&mut *ctx.io.stdout, format!("{verb} {ver} ({})", op.id))
    })
}

pub(crate) fn cmd_decisions(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let tree = client
        .core()?
        .fleet_convergence_tree(None)
        .map_err(core_err_to_cli)?;
    if ctx.opts.format.is_structured() {
        return write_structured(
            ctx,
            &json!({
                "cursor": tree.decisions_cursor,
                "decisions": tree.decisions,
                "snoozes": tree.snoozes,
                "snoozed_decision_count": tree.snoozed_decision_count,
            }),
        );
    }
    if tree.decisions.is_empty() {
        return write_line(
            &mut *ctx.io.stdout,
            format!(
                "No pending cross-device decisions (snoozed: {}).",
                tree.snoozed_decision_count
            ),
        );
    }
    let mut table = HumanTable::new(
        ctx.opts.no_color,
        ["OPERATION", "ACTION", "ANSWER KEY", "REPLIES", "SUMMARY"],
    );
    for d in &tree.decisions {
        let replies = d.replies.join(",");
        table.add_row([
            d.operation.as_str(),
            d.action.as_str(),
            d.answer_key.as_str(),
            replies.as_str(),
            d.summary.as_str(),
        ]);
    }
    table
        .render(&mut *ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

pub(crate) fn cmd_approve(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    answer_decision(ctx, sub, true)
}

pub(crate) fn cmd_deny(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    answer_decision(ctx, sub, false)
}

fn answer_decision(ctx: &mut CliCtx<'_>, sub: &ArgMatches, approve: bool) -> CliResult<()> {
    let op_id = sub
        .get_one::<String>("operation-id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::new("SW_INTENT_ARGUMENTS", "operation ID cannot be empty"))?;
    let client = open_daemon(ctx)?;
    let attempt = match sub
        .get_one::<String>("key")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(k) => k.to_owned(),
        None => {
            let tree = client
                .core()?
                .fleet_convergence_tree(None)
                .map_err(core_err_to_cli)?;
            tree.decisions
                .into_iter()
                .find(|d| d.operation == op_id)
                .map(|d| d.answer_key)
                .ok_or_else(|| {
                    CliError::new(
                        "SW_DECISION_NONE",
                        format!("{op_id} waits on no ask in the decisions queue"),
                    )
                })?
        }
    };
    let descriptor = if approve {
        let always = sub
            .try_get_one::<bool>("always")
            .ok()
            .flatten()
            .copied()
            .unwrap_or(false);
        approve_intent_body(op_id, &attempt, always)
    } else {
        deny_intent_body(op_id, &attempt)
    };
    let args_json = descriptor
        .get("arguments")
        .unwrap_or(&json!({}))
        .to_string();
    let submission = client.answer_operation(op_id, &attempt, &args_json)?;
    if ctx.opts.format.is_structured() {
        return write_structured(
            ctx,
            &json!({
                "operation": op_id,
                "attempt": attempt,
                "approved": approve,
                "outcome": format!("{:?}", submission.outcome),
            }),
        );
    }
    let verb = if approve { "Approved" } else { "Denied" };
    write_line(&mut *ctx.io.stdout, format!("{verb} {op_id} ({attempt})"))
}

pub(crate) fn cmd_snooze(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let op_id = sub
        .get_one::<String>("operation-id")
        .map(|s| s.trim())
        .unwrap_or("");
    if !op_id.starts_with("op_") {
        return Err(CliError::new(
            "SW_UPDATES_ARGUMENTS",
            format!("snooze expects an op_... operation ID, got {op_id:?}"),
        ));
    }
    let for_raw = sub
        .get_one::<String>("for")
        .map(String::as_str)
        .unwrap_or("1h");
    let dur = parse_go_duration(for_raw).map_err(|_| {
        CliError::new(
            "SW_SNOOZE_DURATION_INVALID",
            "--for must be a duration between 1s and 168h (e.g. 1h, 30m)",
        )
    })?;
    let secs = dur.as_secs();
    if !(1..=7 * 24 * 3600).contains(&secs) {
        return Err(CliError::new(
            "SW_SNOOZE_DURATION_INVALID",
            "--for must be a duration between 1s and 168h (e.g. 1h, 30m)",
        ));
    }
    let reason = sub.get_one::<String>("reason").map(String::as_str);
    let descriptor = snooze_intent_body(op_id, Some(secs), reason);
    let args = descriptor
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let op = submit_intent_cmd(
        ctx,
        sw_names::UPDATES_DECISION_SNOOZE_V1,
        &args,
        sub.get_one::<String>("key").map(String::as_str),
        sub.get_flag("no-wait"),
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("snoozed {op_id} for {secs}s ({})", op.id),
        )
    })
}

pub(crate) fn cmd_upgrade(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    cmd_converge(ctx, sub)
}

fn render_convergence_tree(
    w: &mut dyn Write,
    tree: &FleetConvergenceTree,
    no_color: bool,
) -> std::io::Result<()> {
    writeln!(
        w,
        "FLEET CONVERGENCE: peers={} sandboxes={} clients={} quarantines={} decisions={} (snoozed={})",
        tree.peers.len(),
        tree.sandboxes.len(),
        tree.clients.len(),
        tree.quarantines.len(),
        tree.decisions.len(),
        tree.snoozed_decision_count
    )?;
    if !tree.peers.is_empty() {
        let mut table = HumanTable::new(no_color, ["PEER", "ROLE", "BUILD", "SANDBOXES", "STATUS"]);
        for p in &tree.peers {
            let name = p.display_name.as_deref().unwrap_or(&p.daemon);
            let role = p.node_role.as_ref().map_or("-", |r| r.as_str());
            let build = p.build.as_deref().unwrap_or("-");
            let status = if p.revoked {
                "revoked"
            } else if p.quarantined_identity {
                "quarantined"
            } else {
                "ok"
            };
            table.add_row([name, role, build, &p.sandboxes.len().to_string(), status]);
        }
        table.render(w)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_intent_builders_match_expected_capabilities() {
        let approve = approve_intent_body("op_1", "att_1", false);
        assert_eq!(approve["capability"], sw_names::KERNEL_OPERATION_ANSWER_V1);
        assert_eq!(approve["arguments"]["reply"], "once");

        let deny = deny_intent_body("op_1", "att_1");
        assert_eq!(deny["arguments"]["reply"], "reject");

        let snooze = snooze_intent_body("op_1", Some(3600), Some("busy"));
        assert_eq!(snooze["capability"], sw_names::UPDATES_DECISION_SNOOZE_V1);
        assert_eq!(snooze["arguments"]["duration_seconds"], 3600);
        assert_eq!(snooze["arguments"]["reason"], "busy");
    }
}
