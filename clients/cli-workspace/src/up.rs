//! `sw up` command: project manifest startup, ad-hoc local sandbox, and ticket claim routing.

use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::Serialize;
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    discover_somewhere_toml, emit_structured_or, find_safe_git_root, is_forbidden_project_root,
    open_daemon, opt_str, sanitize_machine_name, submit_and_follow_json, writeln_out,
};
use crate::up_helpers::{
    daemon_offers_tickets_role, ensure_workspace_machine, format_cost_banner, is_claim_target,
    parse_manifest_provider, parse_manifest_service_names, select_local_free_provider,
};

const WORKSPACE_CHECKOUT_CLAIM_TYPE: &str = "workspace.checkout";
const PLAN_SCHEMA_VERSION: &str = concat!("sw.plan", ".v1");

/// Structured result emitted by `sw up`.
#[derive(Debug, Clone, Serialize)]
pub struct UpResult {
    pub mode: String,
    pub target: String,
    pub provider: String,
    pub rate_usd_per_hour: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    pub cost_banner: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synced_files: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
    pub pending: bool,
}

/// Builds the `sw up` clap command.
pub fn command() -> Command {
    Command::new("up")
        .about("Start a project workspace, ad-hoc local sandbox, or ticket claim target")
        .arg(Arg::new("target").help("Optional target name or ticket claim ID"))
        .arg(
            Arg::new("plan")
                .long("plan")
                .action(ArgAction::SetTrue)
                .help("Compile and print the execution plan read-only without side effects"),
        )
        .arg(
            Arg::new("dir")
                .long("dir")
                .help("Working directory (default: current directory)"),
        )
        .arg(
            Arg::new("provider")
                .long("provider")
                .help("Explicit provider instance override"),
        )
        .arg(Arg::new("key").long("key").help("Explicit Intent key"))
        .arg(
            Arg::new("no-wait")
                .long("no-wait")
                .action(ArgAction::SetTrue)
                .help("Return once swd accepts the Operation"),
        )
}

/// Executes `sw up`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let target = opt_str(matches, "target");
    let plan_only = matches.get_flag("plan");
    let dir_arg = opt_str(matches, "dir");
    let provider_flag = opt_str(matches, "provider");
    let key = opt_str(matches, "key");
    let no_wait = matches.get_flag("no-wait");

    let work_dir = match dir_arg {
        Some(d) => sw_client_cli_core::context::canonical_dir(Path::new(d)),
        None => std::env::current_dir().map_err(|e| {
            CliError::new("SW_UP_DIR_INVALID", format!("cannot determine cwd: {e}"))
        })?,
    };
    if is_forbidden_project_root(&work_dir) {
        return Err(CliError::new(
            "SW_UP_GIT_REQUIRED",
            format!(
                "refusing `up` in {}; run inside a project repository directory",
                work_dir.display()
            ),
        )
        .with_hint(
            "Change into a project repository (`cd <repo>`) or create one with `git init`.",
        ));
    }

    let manifest_found = discover_somewhere_toml(&work_dir);
    let has_blueprint = work_dir.join("somewhere.env.ts").is_file();
    if manifest_found.is_some() && has_blueprint {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            "both somewhere.toml and somewhere.env.ts exist; remove one to resolve ambiguity",
        ));
    }

    if let Some(t) = target
        && is_claim_target(t)
    {
        let client = open_daemon(ctx)?;
        if daemon_offers_tickets_role(&client) {
            return run_claim_target(ctx, &client, t, provider_flag, plan_only, key, no_wait);
        }
    }

    if let Some((root, manifest_path)) = manifest_found {
        return run_project_manifest(
            ctx,
            &root,
            &manifest_path,
            target,
            provider_flag,
            plan_only,
            key,
            no_wait,
        );
    }

    if has_blueprint {
        return Err(CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!(
                "TypeScript blueprint {} cannot be compiled directly by `up`",
                work_dir.join("somewhere.env.ts").display()
            ),
        )
        .with_hint("Use `somewhere.toml` for declarative startup, or run `sw env up`."));
    }

    run_adhoc(ctx, &work_dir, target, plan_only, key, no_wait)
}

fn run_claim_target(
    ctx: &mut CliCtx<'_>,
    client: &sw_client_cli_core::daemon::DaemonClient,
    target: &str,
    provider_flag: Option<&str>,
    plan_only: bool,
    key: Option<&str>,
    no_wait: bool,
) -> CliResult<()> {
    if plan_only {
        let subject = format!("ws-{}", target.trim().to_ascii_lowercase());
        let mut plan_args = json!({
            "subject": subject,
            "requirements": [{
                "type": "exec.v1",
                "arguments": { "machine": subject }
            }]
        });
        if let Some(prov) = provider_flag {
            plan_args["allowed_instances"] = json!([prov]);
        }
        let (op, _) = submit_and_follow_json(
            ctx,
            client,
            sw_names::WORK_PLAN_V1,
            &plan_args,
            key,
            no_wait,
        )?;
        return emit_structured_or(ctx, &op.body, |ctx| {
            writeln_out(ctx, &format!("Planned {target} (op={})", op.id))
        });
    }
    let mut args = json!({ "ticket": target });
    if let Some(prov) = provider_flag {
        args["on"] = json!(prov);
    }
    let (op, _) =
        submit_and_follow_json(ctx, client, sw_names::WORK_START_V1, &args, key, no_wait)?;
    let prov = provider_flag.unwrap_or("local");
    let res = UpResult {
        mode: "claim".to_owned(),
        target: target.to_owned(),
        provider: prov.to_owned(),
        rate_usd_per_hour: 0.0,
        operation: Some(op.id),
        cost_banner: format_cost_banner(prov, 0.0, &ctx.opts.binary_name),
        services: Vec::new(),
        synced_files: None,
        urls: Vec::new(),
        pending: no_wait && !op.terminal,
    };
    emit_up_result(ctx, &res)
}

#[expect(
    clippy::too_many_arguments,
    reason = "direct mirror of Go runUpProjectManifest"
)]
fn run_project_manifest(
    ctx: &mut CliCtx<'_>,
    root: &Path,
    manifest_path: &Path,
    target_override: Option<&str>,
    provider_flag: Option<&str>,
    plan_only: bool,
    key: Option<&str>,
    no_wait: bool,
) -> CliResult<()> {
    let raw_toml = std::fs::read_to_string(manifest_path).map_err(|e| {
        CliError::new(
            "SW_CONFIG_VALIDATION_FAILED",
            format!("read {}: {e}", manifest_path.display()),
        )
    })?;
    let slug = target_override.map(str::to_owned).unwrap_or_else(|| {
        sanitize_machine_name(
            root.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("workspace"),
        )
    });
    let services = parse_manifest_service_names(&raw_toml);
    let preferred_provider = provider_flag
        .map(str::to_owned)
        .or_else(|| parse_manifest_provider(&raw_toml));
    let ctx_name = ctx.daemon.effective_context().to_owned();
    let has_requires = raw_toml.contains("[requires]");
    let guest_dir = crate::up_helpers::parse_manifest_workdir(&raw_toml)
        .unwrap_or_else(|| format!("/workspace/{slug}"));

    if plan_only {
        let target = match preferred_provider.as_deref() {
            Some(p) if p != "auto" && !slug.contains('/') => format!("{p}/{slug}"),
            _ => slug.clone(),
        };
        let mut steps = vec![json!({
            "id": "sandbox-create",
            "capability": sw_names::MACHINE_CREATE_V1,
            "effect_class": "idempotent_write",
            "after": [],
            "arguments": { "machine": target }
        })];
        for svc in &services {
            steps.push(json!({
                "id": format!("service-{svc}"),
                "capability": sw_names::MACHINE_SERVICE_ENSURE_V1,
                "effect_class": "idempotent_write",
                "after": ["sandbox-create"],
                "arguments": { "machine": target, "service": svc }
            }));
        }
        let plan = json!({
            "version": PLAN_SCHEMA_VERSION,
            "plan_id": format!("project:{slug}"),
            "mode": "diff",
            "context": ctx_name,
            "trust_gate": has_requires,
            "steps": steps,
        });
        let cli_name = ctx.opts.binary_name.clone();
        return emit_structured_or(ctx, &plan, |ctx| {
            let prov = preferred_provider.as_deref().unwrap_or("auto");
            writeln_out(
                ctx,
                &format!("Plan: project:{slug} (target: {target}, provider: {prov})"),
            )?;
            writeln_out(ctx, &format!("Context: {ctx_name}"))?;
            let mut table = HumanTable::new(ctx.opts.no_color, ["STEP", "CAPABILITY", "EFFECT"]);
            for step in &steps {
                table.add_row([
                    step.get("id").and_then(Value::as_str).unwrap_or("-"),
                    step.get("capability")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    step.get("effect_class")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                ]);
            }
            table
                .render(ctx.io.stdout)
                .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
            writeln_out(
                ctx,
                &format!("Next: {cli_name} up | {cli_name} up --plan -o json"),
            )
        });
    }

    let client = open_daemon(ctx)?;
    if has_requires {
        let trust_plan = json!({
            "version": PLAN_SCHEMA_VERSION,
            "plan_id": format!("project:{slug}:trust"),
            "mode": "apply",
            "trust": { "context": ctx_name },
            "steps": []
        });
        let _ = submit_and_follow_json(
            ctx,
            &client,
            sw_names::PLAN_APPLY_V1,
            &trust_plan,
            None,
            false,
        )?;
    }

    let (ensured, prov, rate, op_id, pending) = ensure_workspace_machine(
        ctx,
        &client,
        &slug,
        preferred_provider.as_deref(),
        false,
        key,
        no_wait,
    )?;

    let mut synced_files = None;
    let mut final_op = op_id;
    if !pending {
        let files = crate::dev_plan::collect_sync_candidates(ctx, root, "")
            .map(|c| c.files)
            .unwrap_or_default();
        if !files.is_empty() {
            let summary = crate::dev_sync::sync_files_over_daemon(
                ctx, &client, &ensured, &guest_dir, root, &files,
            )?;
            synced_files = Some(summary.files);
        }
        let claim_args = json!({
            "subject": ensured,
            "type": WORKSPACE_CHECKOUT_CLAIM_TYPE,
            "object": {
                "kind": "value",
                "value": {
                    "root": guest_dir,
                    "project_root": root.display().to_string(),
                }
            }
        });
        submit_and_follow_json(
            ctx,
            &client,
            sw_names::CLAIMS_ASSERT_V1,
            &claim_args,
            None,
            false,
        )?;
        if !services.is_empty() {
            let steps: Vec<Value> = services
                .iter()
                .map(|svc| {
                    json!({
                        "id": format!("service-{svc}"),
                        "capability": sw_names::MACHINE_SERVICE_ENSURE_V1,
                        "effect_class": "idempotent_write",
                        "after": [],
                        "arguments": { "machine": ensured, "service": svc }
                    })
                })
                .collect();
            let mut apply_plan = json!({
                "version": PLAN_SCHEMA_VERSION,
                "plan_id": format!("project:{slug}"),
                "mode": "apply",
                "steps": steps,
            });
            if has_requires {
                apply_plan["trust"] = json!({ "context": ctx_name });
            }
            let (op, _) = submit_and_follow_json(
                ctx,
                &client,
                sw_names::PLAN_APPLY_V1,
                &apply_plan,
                key,
                no_wait,
            )?;
            final_op = Some(op.id);
        }
    }

    let res = UpResult {
        mode: "project".to_owned(),
        target: ensured,
        provider: prov.clone(),
        rate_usd_per_hour: rate,
        operation: final_op,
        cost_banner: format_cost_banner(&prov, rate, &ctx.opts.binary_name),
        services,
        synced_files,
        urls: Vec::new(),
        pending,
    };
    emit_up_result(ctx, &res)
}

fn run_adhoc(
    ctx: &mut CliCtx<'_>,
    work_dir: &Path,
    target_override: Option<&str>,
    plan_only: bool,
    key: Option<&str>,
    no_wait: bool,
) -> CliResult<()> {
    let repo_root = find_safe_git_root(work_dir)?;
    let slug = target_override.map(str::to_owned).unwrap_or_else(|| {
        sanitize_machine_name(
            repo_root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("workspace"),
        )
    });
    let client = open_daemon(ctx)?;
    let (chosen_inst, chosen_rate) = select_local_free_provider(&client)?;
    let target = format!("{chosen_inst}/{slug}");

    if plan_only {
        let plan = json!({
            "version": PLAN_SCHEMA_VERSION,
            "plan_id": format!("adhoc:{slug}"),
            "mode": "diff",
            "steps": [{
                "id": "sandbox-create",
                "capability": sw_names::MACHINE_CREATE_V1,
                "effect_class": "idempotent_write",
                "after": [],
                "arguments": { "machine": target, "instance": chosen_inst }
            }]
        });
        return emit_structured_or(ctx, &plan, |ctx| {
            writeln_out(
                ctx,
                &format!(
                    "Plan: adhoc:{slug} (target: {target}, provider: {chosen_inst}, est. ${chosen_rate:.2}/hr)"
                ),
            )
        });
    }

    let (ensured, prov, rate, op_id, pending) =
        ensure_workspace_machine(ctx, &client, &slug, Some(&chosen_inst), true, key, no_wait)?;
    let res = UpResult {
        mode: "adhoc".to_owned(),
        target: ensured,
        provider: prov.clone(),
        rate_usd_per_hour: rate,
        operation: op_id,
        cost_banner: format_cost_banner(&prov, rate, &ctx.opts.binary_name),
        services: Vec::new(),
        synced_files: None,
        urls: Vec::new(),
        pending,
    };
    emit_up_result(ctx, &res)
}

fn emit_up_result(ctx: &mut CliCtx<'_>, res: &UpResult) -> CliResult<()> {
    let cli_name = ctx.opts.binary_name.clone();
    emit_structured_or(ctx, res, |ctx| {
        let word = if res.pending { "Started" } else { "Ready" };
        writeln_out(
            ctx,
            &format!(
                "{word}: {} ({}, ${:.2}/hr)",
                res.target, res.provider, res.rate_usd_per_hour
            ),
        )?;
        writeln_out(ctx, &res.cost_banner)?;
        if res.pending
            && let Some(op) = &res.operation
        {
            writeln_out(
                ctx,
                &format!("Next: {cli_name} operation follow {op} | {cli_name} status"),
            )
        } else {
            writeln_out(
                ctx,
                &format!(
                    "Next: {cli_name} sh {} | {cli_name} status | {cli_name} down",
                    res.target
                ),
            )
        }
    })
}
