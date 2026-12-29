//! `sw status` command (alias `ps`): daemon, context, machines, workspaces, services, and VPN summary.

use std::collections::{BTreeMap, HashMap};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::Serialize;
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    emit_structured_or, is_local_provider_kind, is_view_unknown, machine_id, machine_provider,
    machine_state, match_provider_row, open_daemon, or_dash, provider_hourly_rate_known,
    read_provider_rows, read_view_unwrapped, writeln_out,
};

/// One workspace row in `sw status`.
#[derive(Debug, Clone, Serialize)]
pub struct StatusWorkspaceRow {
    pub machine: String,
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub state: String,
    pub rate_usd_per_hour: f64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rate_unknown: bool,
}

/// Provider running concurrency summary.
#[derive(Debug, Clone, Serialize)]
pub struct StatusProviderConcurrency {
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub running: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Service readiness row in `sw status`.
#[derive(Debug, Clone, Serialize)]
pub struct StatusServiceRow {
    pub machine: String,
    pub service: String,
    pub readiness: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

/// Full `sw status` report payload.
#[derive(Debug, Clone, Serialize)]
pub struct StatusReport {
    pub context: String,
    pub burn_rate_usd_per_hour: f64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub burn_rate_unknown: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon_build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_state: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<StatusProviderConcurrency>,
    pub workspaces: Vec<StatusWorkspaceRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<StatusServiceRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Builds the `sw status` clap command.
pub fn command() -> Command {
    Command::new("status")
        .alias("ps")
        .about(
            "Show active workspace, service readiness, Context, peers, burn rate, and VPN summary",
        )
        .arg(
            Arg::new("refresh")
                .long("refresh")
                .action(ArgAction::SetTrue)
                .help("Ask swd to refresh inventory before reading status"),
        )
        .arg(
            Arg::new("all-contexts")
                .long("all-contexts")
                .action(ArgAction::SetTrue)
                .help("Show workspaces across all configured workspace contexts"),
        )
        .arg(
            Arg::new("versions")
                .long("versions")
                .action(ArgAction::SetTrue)
                .help("Show installed vs running component versions from local state"),
        )
}

/// Joins a scoped worker handle, converting a thread panic into a structured `SW_INTERNAL` error.
enum ScopedTask<'scope, T> {
    Spawned(std::thread::ScopedJoinHandle<'scope, CliResult<T>>),
    Inline(CliResult<T>),
}

fn finish_scoped<T>(task: ScopedTask<'_, T>, label: &str) -> CliResult<T> {
    match task {
        ScopedTask::Spawned(handle) => handle.join().unwrap_or_else(|_| {
            Err(CliError::new(
                "SW_INTERNAL",
                format!("status {label} thread panicked"),
            ))
        }),
        ScopedTask::Inline(res) => res,
    }
}

/// Executes `sw status`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let refresh = matches.get_flag("refresh");
    let all_contexts = matches.get_flag("all-contexts");
    let versions = matches.get_flag("versions");

    if versions {
        return run_versions(ctx);
    }
    if all_contexts && ctx.daemon.explicit_context.is_some() {
        return Err(CliError::new(
            "SW_CONTEXT_CONFLICT",
            "--all-contexts and --context cannot be used together",
        ));
    }

    let client = open_daemon(ctx)?;
    let mut machine_args = HashMap::new();
    if refresh {
        machine_args.insert("max_age".to_owned(), "0".to_owned());
        machine_args.insert("wait".to_owned(), "5".to_owned());
    }
    if all_contexts {
        machine_args.insert("all_contexts".to_owned(), "true".to_owned());
    }

    let empty_args = HashMap::new();
    macro_rules! spawn_or_inline {
        ($scope:expr, $expr:expr) => {
            match std::thread::Builder::new().spawn_scoped($scope, || $expr) {
                Ok(handle) => ScopedTask::Spawned(handle),
                Err(_) => ScopedTask::Inline($expr),
            }
        };
    }
    let (probe_res, machines_res, providers_res, peers_res, endpoints_res, vpn_res) =
        std::thread::scope(|s| {
            let probe_h = spawn_or_inline!(s, client.probe());
            let machines_h =
                spawn_or_inline!(s, read_view_unwrapped(&client, "machines", &machine_args));
            let providers_h = spawn_or_inline!(s, read_provider_rows(&client));
            let peers_h = spawn_or_inline!(s, read_view_unwrapped(&client, "peers", &empty_args));
            let endpoints_h =
                spawn_or_inline!(s, read_view_unwrapped(&client, "endpoints", &empty_args));
            let vpn_h = spawn_or_inline!(s, read_view_unwrapped(&client, "vpn", &empty_args));
            (
                finish_scoped(probe_h, "probe"),
                finish_scoped(machines_h, "machines"),
                finish_scoped(providers_h, "providers"),
                finish_scoped(peers_h, "peers"),
                finish_scoped(endpoints_h, "endpoints"),
                finish_scoped(vpn_h, "vpn"),
            )
        });

    let daemon_build = probe_res.ok().and_then(|d| d.build);
    let machines = machines_res?;

    let mut warnings = Vec::new();
    let providers = match providers_res {
        Ok(rows) => rows,
        Err(e) => {
            if !is_view_unknown(&e) {
                warnings.push(format!("providers view unavailable: {}", e.message));
            }
            Vec::new()
        }
    };
    let peers_rows = match peers_res {
        Ok(rows) => rows,
        Err(e) => {
            if !is_view_unknown(&e) {
                warnings.push(format!("peers view unavailable: {}", e.message));
            }
            Vec::new()
        }
    };
    let endpoints = match endpoints_res {
        Ok(rows) => rows,
        Err(e) => {
            if !is_view_unknown(&e) {
                warnings.push(format!("endpoints view unavailable: {}", e.message));
            }
            Vec::new()
        }
    };
    let vpn_state = match vpn_res {
        Ok(rows) => rows
            .first()
            .and_then(|r| {
                r.get("state")
                    .or_else(|| r.get("status"))
                    .and_then(Value::as_str)
            })
            .map(str::to_owned),
        Err(_) => None,
    };

    let ctx_label = if all_contexts {
        "all".to_owned()
    } else {
        ctx.daemon.effective_context().to_owned()
    };
    let mut burn_rate = 0.0;
    let mut burn_unknown = false;
    let mut workspaces = Vec::new();
    let mut prov_running: BTreeMap<String, usize> = BTreeMap::new();

    for row in &machines {
        let m_id = machine_id(row).to_owned();
        if m_id.is_empty() {
            continue;
        }
        let state = machine_state(row).to_owned();
        let prov_row = match_provider_row(&providers, row);
        let prov_label = prov_row
            .and_then(|p| p.get("instance").and_then(Value::as_str))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| machine_provider(row))
            .to_owned();
        let mut rate = 0.0;
        let mut rate_unknown = false;
        if state == "running" {
            if !prov_label.is_empty() {
                *prov_running.entry(prov_label.clone()).or_insert(0) += 1;
            }
            if let Some(p) = prov_row {
                let (r, known) = provider_hourly_rate_known(p);
                rate = r;
                rate_unknown = !known;
            } else if !is_local_provider_kind(&prov_label) {
                rate_unknown = true;
            }
            if rate_unknown {
                burn_unknown = true;
                warnings.push(format!(
                    "provider {} economics unavailable (burn rate unknown)",
                    if prov_label.is_empty() {
                        &m_id
                    } else {
                        &prov_label
                    }
                ));
            } else {
                burn_rate += rate;
            }
        }
        workspaces.push(StatusWorkspaceRow {
            machine: m_id,
            provider: prov_label,
            context: row
                .get("context")
                .and_then(Value::as_str)
                .map(str::to_owned),
            state,
            rate_usd_per_hour: rate,
            rate_unknown,
        });
    }
    workspaces.sort_by(|a, b| a.machine.cmp(&b.machine));

    let mut provider_summary = Vec::new();
    for p in &providers {
        let inst = p.get("instance").and_then(Value::as_str).unwrap_or("");
        if inst.is_empty() {
            continue;
        }
        let running = prov_running.get(inst).copied().unwrap_or(0);
        let limit = p
            .get("capacity")
            .and_then(|c| c.get("max_machines"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
        provider_summary.push(StatusProviderConcurrency {
            provider: inst.to_owned(),
            kind: p.get("kind").and_then(Value::as_str).map(str::to_owned),
            running,
            limit,
        });
    }

    let mut services = Vec::new();
    for ep in &endpoints {
        let machine = ep.get("machine").and_then(Value::as_str).unwrap_or("");
        let service = ep.get("service").and_then(Value::as_str).unwrap_or("");
        if machine.is_empty() && service.is_empty() {
            continue;
        }
        services.push(StatusServiceRow {
            machine: machine.to_owned(),
            service: service.to_owned(),
            readiness: ep
                .get("readiness")
                .or_else(|| ep.get("state"))
                .and_then(Value::as_str)
                .unwrap_or("listening")
                .to_owned(),
            url: ep.get("url").and_then(Value::as_str).map(str::to_owned),
            owner: ep.get("owner").and_then(Value::as_str).map(str::to_owned),
        });
    }

    let mut peers = Vec::new();
    for p in &peers_rows {
        let label = p
            .get("display_name")
            .or_else(|| p.get("node"))
            .or_else(|| p.get("daemon"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !label.is_empty() {
            peers.push(label.to_owned());
        }
    }
    peers.sort();
    peers.dedup();

    let report = StatusReport {
        context: ctx_label,
        burn_rate_usd_per_hour: burn_rate,
        burn_rate_unknown: burn_unknown,
        daemon_build,
        vpn_state,
        providers: provider_summary,
        workspaces,
        services,
        peers,
        warnings,
    };

    emit_structured_or(ctx, &report, |ctx| render_status_table(ctx, &report))
}

fn render_status_table(ctx: &mut CliCtx<'_>, r: &StatusReport) -> CliResult<()> {
    let rate_label = if r.burn_rate_unknown {
        format!("${:.2}/hr + unknown", r.burn_rate_usd_per_hour)
    } else {
        format!("${:.2}/hr", r.burn_rate_usd_per_hour)
    };
    writeln_out(ctx, &format!("Context: {}  Burn: {rate_label}", r.context))?;
    if let Some(build) = &r.daemon_build {
        writeln_out(ctx, &format!("Daemon: {build}"))?;
    }
    if let Some(vpn) = &r.vpn_state {
        writeln_out(ctx, &format!("VPN: {vpn}"))?;
    }
    if !r.peers.is_empty() {
        writeln_out(ctx, &format!("Peers: {}", r.peers.join(", ")))?;
    }
    if !r.providers.is_empty() {
        let parts: Vec<String> = r
            .providers
            .iter()
            .map(|p| match p.limit {
                Some(lim) if lim > 0 => format!("{}: {}/{} running", p.provider, p.running, lim),
                _ => format!("{}: {} running", p.provider, p.running),
            })
            .collect();
        writeln_out(ctx, &format!("Providers: {}", parts.join(", ")))?;
    }
    for w in &r.warnings {
        writeln_out(ctx, &format!("warning: {w}"))?;
    }
    if r.workspaces.is_empty() {
        writeln_out(
            ctx,
            &format!(
                "Workspaces: none (run '{} up' in a project directory to start one)",
                ctx.opts.binary_name
            ),
        )?;
    } else {
        let show_ctx = r.context == "all"
            || r.workspaces.iter().any(|w| {
                w.context
                    .as_deref()
                    .is_some_and(|c| !c.is_empty() && c != "default" && c != r.context)
            });
        let headers: Vec<&str> = if show_ctx {
            vec!["WORKSPACE", "PROVIDER", "CONTEXT", "STATE", "RATE/HR"]
        } else {
            vec!["WORKSPACE", "PROVIDER", "STATE", "RATE/HR"]
        };
        let mut table = HumanTable::new(ctx.opts.no_color, headers);
        for ws in &r.workspaces {
            let rate = if ws.rate_unknown {
                "unknown".to_owned()
            } else {
                format!("${:.2}/hr", ws.rate_usd_per_hour)
            };
            if show_ctx {
                table.add_row([
                    ws.machine.as_str(),
                    ws.provider.as_str(),
                    ws.context.as_deref().unwrap_or("default"),
                    ws.state.as_str(),
                    rate.as_str(),
                ]);
            } else {
                table.add_row([
                    ws.machine.as_str(),
                    ws.provider.as_str(),
                    ws.state.as_str(),
                    rate.as_str(),
                ]);
            }
        }
        table
            .render(ctx.io.stdout)
            .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    }
    if !r.services.is_empty() {
        let mut table = HumanTable::new(
            ctx.opts.no_color,
            ["SERVICE", "WORKSPACE", "READINESS", "URL", "OWNER"],
        );
        for svc in &r.services {
            table.add_row([
                svc.service.as_str(),
                svc.machine.as_str(),
                svc.readiness.as_str(),
                or_dash(svc.url.as_deref().unwrap_or("")),
                or_dash(svc.owner.as_deref().unwrap_or("")),
            ]);
        }
        table
            .render(ctx.io.stdout)
            .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    }
    Ok(())
}

/// Reports installed vs running component versions from the local state directory (`--versions`).
pub fn run_versions(ctx: &mut CliCtx<'_>) -> CliResult<()> {
    let versions_file = ctx.daemon.state_dir.join("versions.json");
    let running_build = open_daemon(ctx)
        .ok()
        .and_then(|c| c.probe().ok())
        .and_then(|d| d.build);
    let local_meta: Value = std::fs::read_to_string(&versions_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null);
    let payload = json!({
        "cli_binary": ctx.opts.binary_name,
        "running_daemon_build": running_build,
        "state_dir": ctx.daemon.state_dir.display().to_string(),
        "local_versions": local_meta,
    });
    emit_structured_or(ctx, &payload, |ctx| {
        writeln_out(ctx, &format!("CLI: {}", ctx.opts.binary_name))?;
        writeln_out(
            ctx,
            &format!(
                "Daemon: {}",
                running_build.as_deref().unwrap_or("unreachable")
            ),
        )?;
        if !local_meta.is_null() {
            writeln_out(ctx, &format!("Installed: {local_meta}"))?;
        }
        Ok(())
    })
}
