//! `sw compute` command group: `brief`, `status`, `providers`, `plan`, `recommend`, `usage`.

mod render;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::table::HumanTable;

use crate::helpers::{
    open_daemon, read_view, refresh_arg, submit_intent_cmd, unwrap_view_row, write_line,
    write_structured,
};

use self::render::format_brief_pool_capacity;
pub use self::render::{render_compute_brief_table, render_compute_brief_table_with_source};

const VIEW_COMPUTE_BRIEF: &str = "compute-brief";
const VIEW_PROVIDERS: &str = "providers";

/// Host pressure metrics from `compute-brief`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HostPressure {
    /// Pressure band (`low`, `medium`, `high`, etc.).
    #[serde(default)]
    pub band: String,
    /// Load average ratio relative to core count.
    #[serde(default)]
    pub cpu_load_ratio: f64,
    /// Available memory in MiB.
    #[serde(default)]
    pub mem_available_mib: i64,
    /// Total memory in MiB, when known.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub mem_total_mib: i64,
    /// Count of active heavy jobs on the host.
    #[serde(default)]
    pub active_heavy_jobs: i64,
}

/// Offload policy summary from `compute-brief`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BriefPolicy {
    /// Tier names eligible for automatic offload.
    #[serde(default)]
    pub auto_offload_tiers: Vec<String>,
    /// True when PAYG compute requires explicit approval.
    #[serde(default)]
    pub payg_requires_approval: bool,
}

/// Compute profile advertised by a pool in `compute-brief`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BriefProfile {
    /// Profile identifier.
    #[serde(default)]
    pub id: String,
    /// Memory in MiB.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub mem_mib: i64,
    /// Hourly rate in USD.
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub usd_h: f64,
    /// Profile tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Active pool entry in `compute-brief`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BriefPool {
    /// Pool/instance identifier.
    #[serde(default)]
    pub pool: String,
    /// Optional account scope.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_scope: String,
    /// Optional owning context name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_context: String,
    /// Whether this pool is accessible in the active context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessible: Option<bool>,
    /// Provider kind.
    #[serde(default)]
    pub kind: String,
    /// Billing model (`local_free`, `included_pool`, `payg`, etc.).
    #[serde(default)]
    pub billing_model: String,
    /// Data residency region or class.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub residency: String,
    /// Available memory in MiB.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub available_mib: i64,
    /// Remaining included allowance in USD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance_remaining_usd: Option<f64>,
    /// Total included allowance in USD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowance_limit_usd: Option<f64>,
    /// Running machine usage string (e.g. `"2/10"`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub running: String,
    /// Starts in the last 24h (e.g. `"12/200"`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub starts_24h: String,
    /// Hourly paused storage cost in USD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_usd_h: Option<f64>,
    /// Available sizing profiles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<BriefProfile>,
}

/// Summary of pay-as-you-go pools in `compute-brief`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BriefPaygSummary {
    /// Number of configured PAYG instances.
    #[serde(default)]
    pub count: usize,
    /// Instance names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<String>,
    /// Explanatory note.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// Suggested next action in `compute-brief`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BriefAction {
    /// Capability or runnable command.
    #[serde(default)]
    pub capability: String,
    /// Condition under which to invoke it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub when: String,
}

/// Decoded `compute-brief` View payload matching Go `compute.go`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ComputeBrief {
    /// Optional View cursor.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cursor: String,
    /// Local host pressure metrics.
    #[serde(default)]
    pub host: HostPressure,
    /// Active offload policy summary.
    #[serde(default)]
    pub policy: BriefPolicy,
    /// Deduplicated active compute pools.
    #[serde(default)]
    pub active_pools: Vec<BriefPool>,
    /// Active quota/billing alerts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<String>,
    /// Optional summary of PAYG providers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payg_summary: Option<BriefPaygSummary>,
    /// Count of omitted catalog providers.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub catalog_omitted: usize,
    /// Suggested next actions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_actions: Vec<BriefAction>,
}

/// Local `.somewhere/workloads.yaml` overlay entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadOverlay {
    #[serde(default)]
    pub local: String,
    #[serde(default)]
    pub guest: String,
}

/// One workload definition inside `.somewhere/workloads.yaml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadSpec {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub command: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub strategy: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub memory_mib: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub shape: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub residency: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub needs_vpn: bool,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub shards: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlays: Vec<WorkloadOverlay>,
}

/// Parsed `.somewhere/workloads.yaml` manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkloadManifest {
    #[serde(default)]
    pub version: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo_dir: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserve_paths: Vec<String>,
    #[serde(default)]
    pub workloads: HashMap<String, WorkloadSpec>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}
fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}
fn is_false(v: &bool) -> bool {
    !*v
}

/// Builds the `sw compute` clap command tree.
pub(crate) fn command() -> Command {
    Command::new("compute")
        .about("Inspect live host pressure, active compute pools, and offload readiness")
        .subcommand(
            Command::new("brief")
                .about(
                    "Show compact host pressure, active compute pools, alerts, and local workloads",
                )
                .arg(refresh_arg(
                    "Ask swd to refresh provider telemetry before reading compute-brief",
                )),
        )
        .subcommand(
            Command::new("status")
                .about("Show compute status across host pressure and configured providers")
                .arg(refresh_arg("Ask swd to refresh telemetry first")),
        )
        .subcommand(
            Command::new("providers")
                .about("List active compute pools and providers")
                .arg(refresh_arg("Ask swd to refresh provider telemetry first"))
                .arg(
                    Arg::new("include-previous")
                        .long("include-previous")
                        .action(ArgAction::SetTrue)
                        .help("Include previous observation snapshot in structured output"),
                ),
        )
        .subcommand(
            Command::new("plan")
                .about("Compute a placement plan through swd without allocating a machine")
                .arg(
                    Arg::new("memory-mib")
                        .long("memory-mib")
                        .value_parser(clap::value_parser!(i64))
                        .help("Required memory in MiB"),
                )
                .arg(
                    Arg::new("residency")
                        .long("residency")
                        .help("Optional residency requirement"),
                )
                .arg(
                    Arg::new("allow-payg")
                        .long("allow-payg")
                        .action(ArgAction::SetTrue)
                        .help("Allow pay-as-you-go providers"),
                )
                .arg(
                    Arg::new("instance")
                        .long("instance")
                        .help("Optional provider instance hint"),
                ),
        )
        .subcommand(
            Command::new("recommend")
                .about("Recommend a compute pool from live compute-brief telemetry")
                .arg(
                    Arg::new("memory-mib")
                        .long("memory-mib")
                        .value_parser(clap::value_parser!(i64))
                        .default_value("4096")
                        .help("Required memory in MiB"),
                )
                .arg(refresh_arg("Ask swd to refresh telemetry first")),
        )
        .subcommand(
            Command::new("usage")
                .about("Summarize active pool capacity, running counts, and allowances")
                .arg(refresh_arg("Ask swd to refresh telemetry first")),
        )
}

/// Dispatches `sw compute <subcommand>`.
pub(crate) fn dispatch(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    match matches.subcommand() {
        Some(("brief", sub)) | Some(("status", sub)) => cmd_brief(ctx, sub.get_flag("refresh")),
        Some(("providers", sub)) => crate::provider::list::cmd_list(
            ctx,
            sub.get_flag("refresh"),
            sub.get_flag("include-previous"),
        ),
        Some(("plan", sub)) => cmd_plan(ctx, sub),
        Some(("recommend", sub)) => cmd_recommend(ctx, sub),
        Some(("usage", sub)) => cmd_usage(ctx, sub.get_flag("refresh")),
        None => cmd_brief(ctx, false),
        Some((other, _)) => Err(CliError::new(
            "SW_UNKNOWN_COMMAND",
            format!("unknown compute subcommand {other:?}"),
        )),
    }
}

fn cmd_brief(ctx: &mut CliCtx<'_>, refresh: bool) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let view = read_view(&client, VIEW_COMPUTE_BRIEF, refresh, HashMap::new())?;
    let briefs = decode_compute_brief_rows(&view.rows)?;
    let (manifest_path, manifest, manifest_err) = discover_local_manifest_summary(None);
    if ctx.opts.format.is_structured() {
        let payload = json!({
            "contract_version": sw_client_cli_core::error::CONTRACT_VERSION,
            "view": VIEW_COMPUTE_BRIEF,
            "cursor": view.cursor,
            "rows": view.rows,
            "cached": view.cached,
        });
        return write_structured(ctx, &payload);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    let ctx_name = ctx.daemon.effective_context().to_owned();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let binding = sw_client_cli_core::context::resolve_cli_context(
        ctx.opts.context_name.as_deref(),
        std::env::var("SOMEWHERE_CONTEXT").ok().as_deref(),
        &cwd,
        ctx.opts.config_path.as_deref(),
        home.as_deref(),
    )
    .ok();
    let ctx_source = binding
        .as_ref()
        .map(|resolved| resolved.source.as_str())
        .unwrap_or("default");
    let mut buf = Vec::new();
    render_compute_brief_table_with_source(
        &mut buf,
        view.cursor.as_deref().unwrap_or(""),
        &briefs,
        manifest_path.as_deref(),
        manifest.as_ref(),
        manifest_err.as_deref(),
        &ctx_name,
        Some(ctx_source),
        false,
        ctx.opts.no_color,
    )
    .map_err(|e| CliError::new("SW_IO", e.to_string()))?;
    ctx.io
        .stdout
        .write_all(&buf)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

fn cmd_plan(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let mut args = serde_json::Map::new();
    if let Some(mem) = sub.get_one::<i64>("memory-mib") {
        args.insert("memory_mib".to_owned(), json!(mem));
    }
    if let Some(res) = sub.get_one::<String>("residency") {
        args.insert("residency".to_owned(), json!(res));
    }
    if sub.get_flag("allow-payg") {
        args.insert("allow_payg".to_owned(), json!(true));
    }
    if let Some(inst) = sub.get_one::<String>("instance") {
        args.insert("instance".to_owned(), json!(inst));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::PLACEMENT_PLAN_V1,
        &Value::Object(args),
        None,
        false,
        None,
    )?;
    crate::helpers::render_operation_outcome(ctx, &op, |ctx, op| {
        let res = crate::helpers::operation_result_value(op);
        if let Some(sel) = res
            .get("plan")
            .and_then(|p| p.get("selected"))
            .or_else(|| res.get("selected"))
        {
            write_line(&mut *ctx.io.stdout, format!("Selected: {sel}"))
        } else {
            write_line(&mut *ctx.io.stdout, format!("Planned: {}", op.id))
        }
    })
}

fn cmd_recommend(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let mem = sub.get_one::<i64>("memory-mib").copied().unwrap_or(4096);
    let client = open_daemon(ctx)?;
    let view = read_view(
        &client,
        VIEW_COMPUTE_BRIEF,
        sub.get_flag("refresh"),
        HashMap::new(),
    )?;
    let briefs = decode_compute_brief_rows(&view.rows)?;
    let recommended = briefs.first().and_then(|b| {
        b.active_pools
            .iter()
            .filter(|p| p.accessible != Some(false))
            .filter(|p| p.available_mib == 0 || p.available_mib >= mem)
            .min_by_key(|p| match p.billing_model.as_str() {
                "included_pool" => 0u8,
                "local_free" => 1,
                _ => 2,
            })
            .cloned()
    });
    if ctx.opts.format.is_structured() {
        return write_structured(
            ctx,
            &json!({ "memory_mib": mem, "recommended": recommended }),
        );
    }
    match recommended {
        Some(pool) => write_line(
            &mut *ctx.io.stdout,
            format!(
                "recommended={} kind={} billing={} capacity={}",
                pool.pool,
                pool.kind,
                pool.billing_model,
                format_brief_pool_capacity(&pool)
            ),
        ),
        None => write_line(
            &mut *ctx.io.stdout,
            format!("no active pool matched {mem} MiB"),
        ),
    }
}

fn cmd_usage(ctx: &mut CliCtx<'_>, refresh: bool) -> CliResult<()> {
    let client = open_daemon(ctx)?;
    let view = read_view(&client, VIEW_PROVIDERS, refresh, HashMap::new())?;
    let mut rows = Vec::new();
    for raw in &view.rows {
        let cur = unwrap_view_row(raw);
        let instance = cur.get("instance").and_then(Value::as_str).unwrap_or("");
        let kind = cur.get("kind").and_then(Value::as_str).unwrap_or("");
        let billing = cur
            .get("economics")
            .and_then(|e| e.get("billing_model"))
            .and_then(Value::as_str)
            .unwrap_or("-");
        let running = cur
            .get("economics")
            .and_then(|e| e.get("quotas"))
            .and_then(|q| q.get("active_sandboxes"))
            .map(|a| {
                format!(
                    "{}/{}",
                    a.get("used").and_then(Value::as_i64).unwrap_or(0),
                    a.get("limit").and_then(Value::as_i64).unwrap_or(0)
                )
            })
            .unwrap_or_else(|| "-".to_owned());
        rows.push(json!({
            "instance": instance,
            "kind": kind,
            "billing_model": billing,
            "running": running,
        }));
    }
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, &rows);
    }
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    if rows.is_empty() {
        return write_line(&mut *ctx.io.stdout, "no providers configured");
    }
    let mut table = HumanTable::new(
        ctx.opts.no_color,
        ["INSTANCE", "KIND", "BILLING", "RUNNING"],
    );
    for row in rows {
        table.add_row([
            row["instance"].as_str().unwrap_or(""),
            row["kind"].as_str().unwrap_or(""),
            row["billing_model"].as_str().unwrap_or("-"),
            row["running"].as_str().unwrap_or("-"),
        ]);
    }
    table
        .render(&mut *ctx.io.stdout)
        .map_err(|e| CliError::new("SW_IO", e.to_string()))
}

/// Decodes `compute-brief` View rows directly into [`ComputeBrief`] structs, unwrapping
/// `{"current": ...}` envelopes when present.
pub fn decode_compute_brief_rows(rows: &[Value]) -> CliResult<Vec<ComputeBrief>> {
    let mut out = Vec::with_capacity(rows.len());
    for raw in rows {
        let target = unwrap_view_row(raw);
        let brief: ComputeBrief = serde_json::from_value(target.clone())
            .map_err(|e| CliError::new("SW_DAEMON_PROTOCOL", format!("compute-brief row: {e}")))?;
        out.push(brief);
    }
    Ok(out)
}

/// Walks upward from `start_dir` (or cwd) looking for `.somewhere/workloads.yaml`.
pub fn discover_local_manifest_summary(
    start_dir: Option<&Path>,
) -> (Option<PathBuf>, Option<WorkloadManifest>, Option<String>) {
    let start = match start_dir {
        Some(p) => p.to_path_buf(),
        None => match std::env::current_dir() {
            Ok(d) => d,
            Err(e) => return (None, None, Some(e.to_string())),
        },
    };
    let mut cur = start.as_path();
    let found = loop {
        let candidate = cur.join(".somewhere").join("workloads.yaml");
        if candidate.is_file() {
            break Some(candidate);
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break None,
        }
    };
    let Some(path) = found else {
        return (None, None, None);
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => match serde_saphyr::from_str::<WorkloadManifest>(&text) {
            Ok(manifest) => (Some(path), Some(manifest), None),
            Err(e) => (Some(path), None, Some(e.to_string())),
        },
        Err(e) => (Some(path), None, Some(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_and_render_compute_brief_matches_go_contract() {
        let rows = vec![json!({
            "current": {
                "host": {
                    "band": "low",
                    "cpu_load_ratio": 0.42,
                    "mem_available_mib": 12000,
                    "mem_total_mib": 32768,
                    "active_heavy_jobs": 1
                },
                "policy": {
                    "auto_offload_tiers": ["included_pool"],
                    "payg_requires_approval": true
                },
                "active_pools": [{
                    "pool": "boat",
                    "kind": "boat",
                    "billing_model": "included_pool",
                    "residency": "eu",
                    "available_mib": 16384,
                    "allowance_remaining_usd": 12.5,
                    "allowance_limit_usd": 20.0,
                    "running": "1/4",
                    "starts_24h": "5/200",
                    "profiles": [{"id": "default", "mem_mib": 16384, "usd_h": 0.25, "tags": ["linux"]}]
                }],
                "alerts": ["near daily start budget"],
                "payg_summary": {"count": 1, "instances": ["daytona"], "note": "approval required"},
                "catalog_omitted": 12,
                "next_actions": [{"capability": "sw offload advise"}]
            }
        })];
        let briefs = decode_compute_brief_rows(&rows).expect("decode");
        assert_eq!(briefs.len(), 1);
        assert_eq!(briefs[0].active_pools[0].pool, "boat");

        let mut out = Vec::new();
        render_compute_brief_table(
            &mut out, "dmn:1:7", &briefs, None, None, None, "default", false, true,
        )
        .expect("render");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("CONTEXT: default"));
        assert!(
            text.contains(
                "HOST: band=low cpu_load=0.42 mem_available=12000MiB/32768MiB heavy_jobs=1"
            )
        );
        assert!(text.contains(
            "POLICY: auto_offload=[included_pool] payg_requires_approval=true cursor=dmn:1:7"
        ));
        assert!(text.contains("boat"));
        assert!(text.contains("$12.50/$20.00 left"));
        assert!(text.contains("ALERT: near daily start budget"));
        assert!(text.contains("PAYG: 1 (daytona) — approval required"));
        assert!(text.contains("CATALOG OMITTED: 12"));
        assert!(text.contains("NEXT ACTIONS: sw offload advise"));

        // Verify JSON and YAML encoding preserve key schema fields.
        let mut json_buf = Vec::new();
        sw_client_cli_core::output::encode(
            &mut json_buf,
            sw_client_cli_core::output::Format::Json,
            &briefs[0],
        )
        .expect("json encode");
        let parsed: Value = serde_json::from_slice(&json_buf).expect("json parse");
        assert_eq!(parsed["host"]["band"], "low");
        assert_eq!(parsed["policy"]["payg_requires_approval"], true);

        let mut yaml_buf = Vec::new();
        sw_client_cli_core::output::encode(
            &mut yaml_buf,
            sw_client_cli_core::output::Format::Yaml,
            &briefs[0],
        )
        .expect("yaml encode");
        let yaml_text = String::from_utf8(yaml_buf).expect("utf8");
        assert!(yaml_text.contains("band: low"));
        assert!(yaml_text.contains("pool: boat"));
    }

    #[test]
    fn discover_manifest_reads_workloads_yaml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("a").join("b");
        std::fs::create_dir_all(&sub).expect("mkdir sub");
        let sw_dir = dir.path().join(".somewhere");
        std::fs::create_dir_all(&sw_dir).expect("mkdir .somewhere");
        std::fs::write(
            sw_dir.join("workloads.yaml"),
            "version: 1\nworkloads:\n  test:\n    command: cargo test\n    memory_mib: 8192\n    tags: [rust]\n",
        )
        .expect("write");
        let (path, manifest, err) = discover_local_manifest_summary(Some(&sub));
        assert!(err.is_none(), "unexpected err: {err:?}");
        assert!(path.is_some());
        let m = manifest.expect("manifest");
        assert_eq!(m.workloads["test"].command, "cargo test");
    }

    #[test]
    fn providers_subcommand_parses_include_previous_flag() {
        let with_flag = command()
            .try_get_matches_from(["compute", "providers", "--include-previous"])
            .expect("parse with --include-previous");
        let sub = with_flag
            .subcommand_matches("providers")
            .expect("providers subcommand");
        assert!(sub.get_flag("include-previous"));

        let default = command()
            .try_get_matches_from(["compute", "providers"])
            .expect("parse without --include-previous");
        let sub = default
            .subcommand_matches("providers")
            .expect("providers subcommand");
        assert!(!sub.get_flag("include-previous"));
    }
}
