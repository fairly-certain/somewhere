//! `machine destroy` with deterministic `--plan` / `--apply-plan` verification.

use std::collections::HashMap;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::output::Format;

use crate::helpers::{
    ResolvedMachine, confirm_destructive, host_arg, key_arg, no_wait_arg, open_daemon, read_view,
    render_operation_outcome, resolve_machine, resolve_machine_from_list, submit_intent_cmd,
    unwrap_view_row, write_line, write_structured,
};
use crate::provider::sign::sha256_hex;

pub(crate) fn destroy_command() -> Command {
    Command::new("destroy")
        .visible_aliases(["rm", "delete"])
        .about("Analyze and destroy one exact development machine through swd")
        .arg(Arg::new("name").required(true).value_name("NAME"))
        .arg(Arg::new("force").long("force").action(ArgAction::SetTrue))
        .arg(Arg::new("yes").long("yes").action(ArgAction::SetTrue))
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("plan").long("plan").action(ArgAction::SetTrue))
        .arg(Arg::new("apply-plan").long("apply-plan"))
        .arg(host_arg())
        .arg(key_arg())
        .arg(no_wait_arg())
}

fn validate_plan_flags(sub: &ArgMatches) -> CliResult<(bool, Option<String>)> {
    let plan_only = sub.get_flag("plan");
    let apply_raw = sub.get_one::<String>("apply-plan");
    let apply_trimmed = apply_raw.map(|s| s.trim());
    if plan_only && apply_raw.is_some() {
        return Err(CliError::new(
            "SW_USAGE",
            "--plan and --apply-plan cannot be used together",
        )
        .with_hint(
            "Run with --plan first to compute a plan_hash, then re-run with --apply-plan <hash>.",
        ));
    }
    if let Some(t) = apply_trimmed
        && t.is_empty()
    {
        return Err(
            CliError::new("SW_USAGE", "--apply-plan requires a non-empty plan hash")
                .with_hint("Run with --plan first to obtain a plan_hash."),
        );
    }
    Ok((plan_only, apply_trimmed.map(str::to_owned)))
}

fn compute_plan_hash(verb: &str, resolved_target: &str, params: &Value) -> CliResult<String> {
    let canonical = json!({
        "verb": verb.trim(),
        "resolved_target": resolved_target.trim(),
        "params": params,
    });
    let text = sw_digest::canonicalize(&canonical.to_string())
        .map_err(|e| CliError::new("SW_PLAN_ERROR", format!("canonicalize plan: {e}")))?;
    Ok(format!("sha256:{}", sha256_hex(text.as_bytes())))
}

fn build_destroy_plan(
    binary: &str,
    m: &ResolvedMachine,
    force: bool,
    host: Option<&str>,
) -> CliResult<(Value, String)> {
    let mut params = m.intent_args();
    params.insert("force".to_owned(), json!(force));
    if let Some(g) = m.generation {
        params.insert("resource_generation".to_owned(), json!(g));
    }
    let params_val = Value::Object(params);
    let plan_hash = compute_plan_hash("machine destroy", &m.machine, &params_val)?;
    let mut base = format!("{binary} machine destroy {}", m.machine);
    if let Some(h) = host
        && !h.trim().is_empty()
    {
        base.push_str(&format!(" --host {}", h.trim()));
    }
    if force {
        base.push_str(" --force");
    }
    let apply_command = format!("{base} --apply-plan {plan_hash}");
    let plan = json!({
        "contract_version": "v9",
        "mode": "plan",
        "verb": "machine destroy",
        "capability": sw_names::MACHINE_DELETE_V1,
        "resolved_target": m.machine,
        "params": params_val,
        "plan_hash": plan_hash,
        "apply_command": apply_command,
        "details": {
            "provider": m.provider,
            "host": m.host,
            "observed": m.observed,
        },
    });
    Ok((plan, format!("{base} --plan")))
}

fn render_plan(ctx: &mut CliCtx<'_>, plan: &Value) -> CliResult<()> {
    if ctx.opts.format == Format::Quiet || ctx.opts.quiet {
        return Ok(());
    }
    if ctx.opts.format.is_structured() {
        return write_structured(ctx, plan);
    }
    write_line(
        &mut *ctx.io.stdout,
        format!("Plan:       {}", plan["verb"].as_str().unwrap_or("")),
    )?;
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "Target:     {}",
            plan["resolved_target"].as_str().unwrap_or("")
        ),
    )?;
    write_line(
        &mut *ctx.io.stdout,
        format!("Capability: {}", plan["capability"].as_str().unwrap_or("")),
    )?;
    write_line(
        &mut *ctx.io.stdout,
        format!("Plan hash:  {}", plan["plan_hash"].as_str().unwrap_or("")),
    )?;
    write_line(
        &mut *ctx.io.stdout,
        format!(
            "Apply:      {}",
            plan["apply_command"].as_str().unwrap_or("")
        ),
    )
}

fn row_is_peer(raw: &Value) -> bool {
    let cur = unwrap_view_row(raw);
    let source = raw
        .get("source")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cur.get("provider_instance")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("local");
    source.contains('/')
}

fn peer_host_label(raw: &Value, m: &ResolvedMachine) -> String {
    if !m.host.trim().is_empty() && m.host != "local" {
        return m.host.clone();
    }
    if !m.owner.trim().is_empty() && m.owner != "local" {
        return m.owner.clone();
    }
    let cur = unwrap_view_row(raw);
    let source = raw
        .get("source")
        .and_then(Value::as_str)
        .or_else(|| cur.get("provider_instance").and_then(Value::as_str))
        .unwrap_or("");
    source
        .split_once('/')
        .map_or_else(|| "peer".to_owned(), |(origin, _)| origin.to_owned())
}

fn resolve_destroy_machine(
    client: &sw_client_cli_core::daemon::DaemonClient,
    target: &str,
    host_filter: Option<&str>,
) -> CliResult<(ResolvedMachine, Option<String>)> {
    if let Some(host) = host_filter.map(str::trim).filter(|s| !s.is_empty()) {
        let m = resolve_machine(client, target, Some(host))?;
        return Ok((m, None));
    }
    let view = read_view(client, "machines", false, HashMap::new())?;
    let mut local = Vec::new();
    let mut peers = Vec::new();
    let mut peer_hosts = HashMap::new();
    for raw in &view.rows {
        let Some(m) = ResolvedMachine::from_view_row(raw) else {
            continue;
        };
        if row_is_peer(raw) {
            peer_hosts.insert(m.machine.clone(), peer_host_label(raw, &m));
            peers.push(m);
        } else {
            local.push(m);
        }
    }
    match resolve_machine_from_list(client, &local, target, None) {
        Ok(m) => {
            let trimmed = target.trim();
            let bare = trimmed
                .split_once('/')
                .map_or(trimmed, |(_, name)| name.trim());
            let peer_note = peers
                .iter()
                .find(|p| {
                    p.name.eq_ignore_ascii_case(bare) || p.machine.eq_ignore_ascii_case(trimmed)
                })
                .map(|p| {
                    let host = peer_hosts
                        .get(&p.machine)
                        .cloned()
                        .unwrap_or_else(|| p.host.clone());
                    format!(
                        "note: {target} also exists on peer host {host}; destroying local {}",
                        m.machine
                    )
                });
            Ok((m, peer_note))
        }
        Err(err) if err.code == "SW_MACHINE_NOT_FOUND" => {
            match resolve_machine_from_list(client, &peers, target, None) {
                Ok(pm) => {
                    let host = peer_hosts
                        .get(&pm.machine)
                        .cloned()
                        .unwrap_or_else(|| pm.host.clone());
                    Err(CliError::new(
                        "SW_MACHINE_REMOTE_REQUIRES_HOST",
                        format!(
                            "machine {} is on peer host {host}, not this host",
                            pm.machine
                        ),
                    )
                    .with_hint(format!(
                        "Re-run with `--host {host}` to destroy {} on {host}.",
                        pm.machine
                    )))
                }
                Err(peer_err) if peer_err.code == "SW_MACHINE_AMBIGUOUS" => Err(CliError::new(
                    "SW_MACHINE_REMOTE_REQUIRES_HOST",
                    peer_err.message.clone(),
                )
                .with_hint("Name the peer host with --host <host>.")),
                Err(_) => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn cmd_destroy(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let (plan_only, expected_plan_hash) = validate_plan_flags(sub)?;
    let target = sub
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or("");
    let host = sub.get_one::<String>("host").map(String::as_str);
    let force = sub.get_flag("force");
    let mut yes = sub.get_flag("yes");
    let dry_run = sub.get_flag("dry-run");
    let key = sub.get_one::<String>("key").map(String::as_str);
    let no_wait = sub.get_flag("no-wait");

    let (m, peer_note) = {
        let client = open_daemon(ctx)?;
        resolve_destroy_machine(&client, target, host)?
    };
    if let Some(note) = peer_note {
        let _ = writeln!(ctx.io.stderr, "{note}");
    }

    if plan_only || expected_plan_hash.is_some() {
        let (plan, replan_cmd) = build_destroy_plan(&ctx.opts.binary_name, &m, force, host)?;
        if plan_only {
            return render_plan(ctx, &plan);
        }
        let expected = expected_plan_hash.as_deref().unwrap_or("");
        let actual = plan["plan_hash"].as_str().unwrap_or("");
        if !expected.eq_ignore_ascii_case(actual) {
            return Err(CliError::new(
                "SW_PLAN_DRIFT",
                format!(
                    "plan hash mismatch for machine destroy on {}: expected {expected}, current plan is {actual}",
                    m.machine
                ),
            )
            .with_hint(format!(
                "Re-run `{replan_cmd}` to inspect the current plan, then re-run with its new --apply-plan hash."
            )));
        }
        yes = true;
    }

    if dry_run {
        let res = json!({
            "machine": m.machine,
            "provider": m.provider,
            "host": m.host,
            "observed": m.observed,
            "resource_generation": m.generation,
            "force": force,
            "dry_run": true,
            "deleted": false,
        });
        if ctx.opts.format.is_structured() {
            return write_structured(ctx, &res);
        }
        return write_line(
            &mut *ctx.io.stdout,
            format!("dry-run: would destroy {} (no delete submitted)", m.machine),
        );
    }

    confirm_destructive(
        ctx,
        yes,
        &format!("Destroy machine {}?", m.machine),
        &format!(
            "Re-run with `sw machine destroy {} --yes` to skip confirmation.",
            m.machine
        ),
    )?;

    let mut args = m.intent_args();
    if let Some(g) = m.generation {
        args.insert("resource_generation".to_owned(), json!(g));
    }
    if force {
        args.insert("force".to_owned(), json!(true));
    }
    let op = submit_intent_cmd(
        ctx,
        sw_names::MACHINE_DELETE_V1,
        &Value::Object(args),
        key,
        no_wait,
        None,
    )?;
    render_operation_outcome(ctx, &op, |ctx, op| {
        write_line(
            &mut *ctx.io.stdout,
            format!("destroyed {} ({})", m.machine, op.id),
        )
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use sw_client_cli_core::context::{CliIo, DaemonPaths, GlobalOptions};
    use sw_client_cli_core::process::ExecRunner;
    use sw_client_core::fake::FakeDaemon;
    use sw_client_core::fixture::{FixtureSamples, FixtureSetup};
    use sw_client_core::{HostClock, SystemClock};

    use super::*;

    fn start_fake(dir: &std::path::Path) -> (Arc<FakeDaemon>, DaemonPaths) {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("repo root");
        let state_dir = dir.join("state");
        let paths = DaemonPaths {
            socket: dir.join("sw.sock"),
            store: state_dir.join("client.sqlite"),
            intents: state_dir.join("intents"),
            state_dir,
            context_name: "default".to_owned(),
            explicit_context: None,
        };
        let setup = FixtureSetup {
            clock_ms: SystemClock.now_ms(),
            daemon_id: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R1".to_owned(),
            epoch: 1,
            build: "swd test-1".to_owned(),
            samples: FixtureSamples {
                daemon: "contract/samples/kernel-view-daemon.json".to_owned(),
                registry: "contract/samples/kernel-view-registry.json".to_owned(),
                machines: "contract/samples/kernel-view-machines.json".to_owned(),
                operation: "contract/samples/kernel-operation-start-accepted.json".to_owned(),
                journal: "contract/samples/kernel-journal-start-machine.json".to_owned(),
            },
            client: "sw-cli".to_owned(),
            receipt_ttl_ms: 7 * 24 * 3600 * 1000,
        };
        let clock: Arc<dyn HostClock> = Arc::new(SystemClock);
        let fake = FakeDaemon::start(
            paths.socket.to_string_lossy().into_owned(),
            root.to_string_lossy().into_owned(),
            setup,
            clock,
        )
        .expect("start fake");
        (fake, paths)
    }

    #[test]
    fn destroy_plan_and_dry_run_never_submit_delete_and_drift_refuses() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (fake, paths) = start_fake(dir.path());
        let machines_sample: Value = serde_json::from_str(
            &std::fs::read_to_string(
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../contract/samples/kernel-view-machines.json"),
            )
            .expect("read machines sample"),
        )
        .expect("parse machines sample");
        let mut machines = machines_sample;
        machines["rows"] = json!([{
            "current": {
                "machine": "docker/dev-1",
                "provider_instance": "docker",
                "observed": "running",
                "resource": { "id": "res_1", "generation": 7 },
                "fleet": { "name": "dev-1", "provider": "docker", "state": "running" }
            },
            "owner": "local"
        }]);
        fake.serve_view("machines".to_owned(), None, machines.to_string())
            .expect("serve machines");

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut stdin = std::io::empty();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };

        // Even with --yes and --force, --plan must NEVER submit machine.delete.v1.
        let plan_m = destroy_command().get_matches_from([
            "destroy",
            "docker/dev-1",
            "--plan",
            "--yes",
            "--force",
        ]);
        cmd_destroy(&mut ctx, &plan_m).expect("plan");
        assert_eq!(fake.counters().operations, 0);
        let plan: Value = serde_json::from_slice(&stdout).expect("plan json");
        assert_eq!(plan["mode"], "plan");
        assert_eq!(plan["resolved_target"], "docker/dev-1");
        assert_eq!(plan["params"]["instance"], "docker");
        assert!(plan["plan_hash"].as_str().unwrap().starts_with("sha256:"));

        // --dry-run must also NEVER submit machine.delete.v1.
        stdout.clear();
        let mut stdin2 = std::io::empty();
        let mut ctx2 = CliCtx {
            opts: GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin2, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let dry_m =
            destroy_command().get_matches_from(["destroy", "docker/dev-1", "--dry-run", "--yes"]);
        cmd_destroy(&mut ctx2, &dry_m).expect("dry-run");
        assert_eq!(fake.counters().operations, 0);
        let dry: Value = serde_json::from_slice(&stdout).expect("dry json");
        assert_eq!(dry["deleted"], false);

        // Wrong --apply-plan hash must fail with SW_PLAN_DRIFT without deleting.
        let mut stdin3 = std::io::empty();
        let mut ctx3 = CliCtx {
            opts: GlobalOptions::default(),
            daemon: paths,
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin3, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let drift_m = destroy_command().get_matches_from([
            "destroy",
            "docker/dev-1",
            "--apply-plan",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ]);
        assert_eq!(
            cmd_destroy(&mut ctx3, &drift_m).expect_err("drift").code,
            "SW_PLAN_DRIFT"
        );
        assert_eq!(fake.counters().operations, 0);

        // Mutual exclusion check
        let both_m = destroy_command().get_matches_from([
            "destroy",
            "docker/dev-1",
            "--plan",
            "--apply-plan",
            "sha256:1234",
        ]);
        assert_eq!(
            cmd_destroy(&mut ctx3, &both_m).expect_err("both").code,
            "SW_USAGE"
        );

        fake.stop();
    }

    fn machine_row(machine: &str, host: &str, owner: &str, source: &str, generation: i64) -> Value {
        let name = machine.split_once('/').map_or(machine, |(_, n)| n);
        json!({
            "current": {
                "machine": machine,
                "provider_instance": machine.split_once('/').map_or("docker", |(i, _)| i),
                "observed": "running",
                "host": host,
                "resource": { "id": format!("res_{host}_{name}"), "generation": generation },
                "fleet": { "name": name, "provider": "docker", "state": "running" }
            },
            "owner": owner,
            "source": source
        })
    }

    #[test]
    fn destroy_prefers_local_host_and_requires_host_for_peer_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (fake, paths) = start_fake(dir.path());
        let local = machine_row("docker/dev-1", "mac", "dmn_local", "local", 7);
        let peer = machine_row("docker/dev-1", "linux", "dmn_peer", "dmn_peer/docker", 9);
        let make_view = |rows: Vec<Value>| {
            json!({
                "contract_version": 9,
                "view": "machines",
                "cursor": "dmn_00000000000000000000000001:1:1",
                "fold": "sha256:0000000000000000000000000000000000000000000000000000000000000001",
                "arguments": {},
                "budget": { "bytes": 16384 },
                "contradictions": [],
                "coverage": [],
                "rows": rows,
                "omissions": { "rows": 0 }
            })
        };

        // Both hosts hold the name: local wins, with a stderr note naming the peer host.
        fake.serve_view(
            "machines".to_owned(),
            None,
            make_view(vec![local.clone(), peer.clone()]).to_string(),
        )
        .expect("serve machines");
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let local_m =
            destroy_command().get_matches_from(["destroy", "docker/dev-1", "--dry-run", "--yes"]);
        cmd_destroy(&mut ctx, &local_m).expect("local dry-run");
        drop(ctx);
        let out: Value = serde_json::from_slice(&stdout).expect("dry json");
        assert_eq!(out["resource_generation"], 7);
        let err_text = String::from_utf8_lossy(&stderr);
        assert!(
            err_text.contains("linux"),
            "expected peer host note: {err_text}"
        );

        // Peer-only: refused without --host, and allowed when --host names the peer.
        fake.serve_view(
            "machines".to_owned(),
            None,
            make_view(vec![peer]).to_string(),
        )
        .expect("serve peer machines");
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let peer_m =
            destroy_command().get_matches_from(["destroy", "docker/dev-1", "--dry-run", "--yes"]);
        let err = cmd_destroy(&mut ctx, &peer_m).expect_err("peer-only must refuse");
        assert_eq!(err.code, "SW_MACHINE_REMOTE_REQUIRES_HOST");
        assert!(
            err.message.contains("linux") || err.hint.as_deref().unwrap_or("").contains("linux"),
            "peer host missing from refusal: {err:?}"
        );

        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: paths,
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let host_m = destroy_command().get_matches_from([
            "destroy",
            "docker/dev-1",
            "--host",
            "linux",
            "--dry-run",
            "--yes",
        ]);
        cmd_destroy(&mut ctx, &host_m).expect("peer dry-run with --host");
        let out: Value = serde_json::from_slice(&stdout).expect("peer dry json");
        assert_eq!(out["resource_generation"], 9);
        assert_eq!(fake.counters().operations, 0);
        fake.stop();
    }
}
