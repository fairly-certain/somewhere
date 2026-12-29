//! `sw agent setup` — install/uninstall/status embedded Agent Skills and update MCP server
//! configs via `agent_setup_mcp`. Mirrors `clients/cli/pkg/cli/agent_setup.go`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::agent_setup_mcp::apply_mcp_targets;
use crate::helpers::{emit_json_default, flag_bool, many_str, opt_str, user_home};
use crate::mcp_names::validate_mcp_profile;
use crate::skills_cmd::{
    HARNESS_DIRS, MANAGED_SKILLS, install_managed_skills, remove_managed_skills,
};

const SUPPORTED_CLIENTS: &[&str] = &["claude", "codex", "opencode", "cursor", "pi", "omp"];
const GRANT_WAIT_TIMEOUT_MS: i64 = 60_000;
const GRANT_POLL_INTERVAL_MS: u64 = 25;

pub(crate) fn setup_command() -> Command {
    Command::new("setup")
        .about("Configure agent harnesses with Somewhere skills and optional MCP")
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("uninstall")
                .long("uninstall")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("mcp").long("mcp").action(ArgAction::SetTrue))
        .arg(
            Arg::new("no-skills")
                .long("no-skills")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("clients")
                .long("clients")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("mcp-profile")
                .long("mcp-profile")
                .default_value("coding"),
        )
        .arg(Arg::new("home").long("home"))
        .arg(Arg::new("skills-dir").long("skills-dir"))
}

pub(crate) fn dispatch_setup(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    let profile = validate_mcp_profile(opt_str(sub, "mcp-profile").unwrap_or("coding"))?;
    let clients = parse_client_filter(&many_str(sub, "clients"))?;
    let home = match opt_str(sub, "home").filter(|s| !s.trim().is_empty()) {
        Some(h) => PathBuf::from(h),
        None => user_home()?,
    };
    let dry_run = flag_bool(sub, "dry-run");
    let uninstall = flag_bool(sub, "uninstall");
    let with_mcp = flag_bool(sub, "mcp");
    let with_skills = !flag_bool(sub, "no-skills");
    let skills_dir = opt_str(sub, "skills-dir").map(Path::new);
    let binary = canonical_binary_path(&home);

    let report = run_agent_setup(
        &home,
        &binary,
        profile,
        clients.as_ref(),
        with_skills,
        with_mcp || uninstall,
        dry_run,
        uninstall,
        skills_dir,
    )?;
    emit_json_default(ctx, &report)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_agent_setup(
    home: &Path,
    binary: &str,
    profile: &str,
    clients: Option<&BTreeSet<String>>,
    with_skills: bool,
    with_mcp: bool,
    dry_run: bool,
    uninstall: bool,
    skills_source_dir: Option<&Path>,
) -> CliResult<Value> {
    let skills_summary = if with_skills {
        if uninstall {
            let count = if dry_run {
                count_managed_skill_entries(home)
            } else {
                remove_managed_skills(home, true)?
            };
            json!({
                "action": if dry_run { "would-remove" } else { "removed" },
                "count": count,
                "managed_skills": MANAGED_SKILLS.len(),
            })
        } else {
            let count = if dry_run {
                count_managed_skill_entries(home)
            } else {
                install_managed_skills(home, skills_source_dir)?
            };
            json!({
                "action": if dry_run { "would-ensure" } else { "installed" },
                "count": count,
                "managed_skills": MANAGED_SKILLS.len(),
            })
        }
    } else {
        Value::Null
    };

    let mcp_clients = if with_mcp {
        apply_mcp_targets(home, binary, profile, clients, dry_run, uninstall)?
    } else {
        Vec::new()
    };

    Ok(json!({
        "home": home.display().to_string(),
        "dry_run": dry_run,
        "uninstall": uninstall,
        "skills_enabled": with_skills,
        "skills": skills_summary,
        "mcp_enabled": with_mcp,
        "mcp_profile": if with_mcp && !uninstall { Some(profile) } else { None },
        "binary": if with_mcp && !uninstall { Some(binary) } else { None },
        "mcp_clients": mcp_clients,
    }))
}

fn count_managed_skill_entries(home: &Path) -> usize {
    let base = home.join(".agents/skills");
    let mut count = MANAGED_SKILLS
        .iter()
        .filter(|n| base.join(n).exists())
        .count();
    for rel in HARNESS_DIRS {
        let dir = home.join(rel);
        count += MANAGED_SKILLS
            .iter()
            .filter(|n| dir.join(n).symlink_metadata().is_ok())
            .count();
    }
    count
}

fn canonical_binary_path(home: &Path) -> String {
    for name in ["somewhere", "sw"] {
        let p = home.join(".local/bin").join(name);
        if p.is_file() {
            return p.display().to_string();
        }
    }
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "somewhere".to_owned())
}

fn parse_client_filter(raw: &[String]) -> CliResult<Option<BTreeSet<String>>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let mut allowed = BTreeSet::new();
    for item in raw {
        for part in item.split(',') {
            let name = part.trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if !SUPPORTED_CLIENTS.contains(&name.as_str()) {
                return Err(CliError::new(
                    "SW_AGENT_CLIENT_UNKNOWN",
                    format!(
                        "unknown agent client {name:?}; supported: {}",
                        SUPPORTED_CLIENTS.join(", ")
                    ),
                ));
            }
            allowed.insert(name);
        }
    }
    Ok(Some(allowed))
}

/// Dispatches `sw agent grant`: submits `kernel.delegation.grant.v1` with RFC3339 `expires`,
/// waits until the grant holds its delegation (waiting on `time`) rather than until expiry,
/// and prints the delegation block as JSON.
pub(crate) fn dispatch_grant(ctx: &mut CliCtx<'_>, sub: &ArgMatches) -> CliResult<()> {
    use serde_json::Value;
    use sw_client_cli_core::daemon::{new_intent_key, refusal_to_cli, submission_outcome_error};
    use sw_client_cli_core::output::{Format, encode};
    use sw_client_core::{HostClock as _, Outcome, SystemClock};

    let ceiling = crate::helpers::opt_str(sub, "ceiling").unwrap_or_default();
    let dur =
        crate::helpers::parse_duration_str(crate::helpers::opt_str(sub, "expires").unwrap_or(""))?;
    if dur.is_zero() {
        return Err(CliError::new(
            "SW_GRANT_EXPIRY",
            "--expires is a positive duration such as 2h",
        ));
    }
    let harness = crate::helpers::opt_str(sub, "harness").unwrap_or("claude");
    let run = crate::helpers::opt_str(sub, "run")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let k = new_intent_key();
            let suffix = k.strip_prefix("cli-").unwrap_or(&k).to_ascii_lowercase();
            format!("agent:{harness}/run-{suffix}")
        });

    let now_s = SystemClock.now_ms().div_euclid(1000);
    let expires_s = now_s.saturating_add(i64::try_from(dur.as_secs()).unwrap_or(i64::MAX));
    let expires_ts = jiff::Timestamp::from_second(expires_s)
        .map_err(|e| CliError::new("SW_GRANT_EXPIRY", format!("invalid expiry timestamp: {e}")))?
        .to_string();

    let payload = json!({
        "run": run,
        "ceiling": ceiling,
        "expires": expires_ts,
    });
    let args_json = serde_json::to_string(&payload)
        .map_err(|e| CliError::new("SW_INTENT_ARGUMENTS", e.to_string()))?;
    let client = crate::helpers::open_daemon(ctx)?;
    let submission =
        client.submit_intent(sw_names::KERNEL_DELEGATION_GRANT_V1, &args_json, None, None)?;
    if let Some(ref refusal) = submission.refusal {
        if ctx.opts.format.is_structured()
            && let Ok(val) = serde_json::from_str::<Value>(&refusal.body)
        {
            encode(ctx.io.stdout, ctx.opts.format, &val)?;
        }
        return Err(refusal_to_cli(
            refusal,
            submission.operation.as_ref().map(|o| o.id.as_str()),
        ));
    }
    if submission.outcome != Outcome::Accepted {
        return Err(submission_outcome_error(
            &submission.intent.key,
            submission.outcome,
            submission.reason,
            submission.operation.as_ref(),
            submission.refusal.as_ref(),
        ));
    }
    let op = submission.operation.ok_or_else(|| {
        CliError::new("SW_DAEMON_PROTOCOL", "accepted grant carried no operation")
    })?;
    let op_id = op.id.clone();

    let body = poll_grant_operation(
        op,
        &op_id,
        &ctx.cancel,
        &SystemClock,
        GRANT_WAIT_TIMEOUT_MS,
        |id| client.operation_raw(id),
    )?;

    let granted_by = body
        .get("decisions")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::new("SW_GRANT_DECISION", format!("{op_id} holds no Decision")))?;
    let person = body
        .pointer("/intent/principal")
        .and_then(Value::as_str)
        .unwrap_or("");
    let out = json!({
        "principal": run,
        "operation": op_id,
        "delegation": {
            "for": person,
            "ceiling": ceiling,
            "expires": expires_ts,
            "granted_by": granted_by,
        }
    });
    let _ = writeln!(
        ctx.io.stderr,
        "Delegated {ceiling} to {run} until {expires_ts}"
    );
    encode(ctx.io.stdout, Format::Json, &out)
}

fn poll_grant_operation(
    mut op: sw_client_core::OperationRecord,
    op_id: &str,
    cancel: &std::sync::atomic::AtomicBool,
    clock: &dyn sw_client_core::HostClock,
    timeout_ms: i64,
    mut fetch_op: impl FnMut(&str) -> CliResult<sw_client_core::OperationRecord>,
) -> CliResult<Value> {
    use std::sync::atomic::Ordering;
    use sw_client_cli_core::error::EXIT_OPERATION_CANCELLED;

    let deadline_ms = clock.now_ms().saturating_add(timeout_ms);
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(
                CliError::new("SW_OPERATION_CANCELLED", "operation cancelled")
                    .with_operation(op_id)
                    .with_exit_code(EXIT_OPERATION_CANCELLED),
            );
        }
        let parsed: Value = serde_json::from_str(&op.body).map_err(|e| {
            CliError::new("SW_DAEMON_PROTOCOL", format!("decode grant operation: {e}"))
        })?;
        if op.terminal {
            if op.state == "succeeded" {
                return Ok(parsed);
            }
            let err_obj = parsed.pointer("/result/error");
            let code = err_obj
                .and_then(|e| e.get("reason").or_else(|| e.get("code")))
                .and_then(Value::as_str)
                .unwrap_or("SW_GRANT_FAILED");
            let msg = err_obj
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("delegation grant failed");
            return Err(CliError::new(code.to_owned(), msg).with_operation(op_id));
        }
        if op.state == "waiting" {
            let waiting_on = parsed.pointer("/waiting/on").and_then(Value::as_str);
            if waiting_on == Some("time") {
                return Ok(parsed);
            }
            return Err(CliError::new(
                "SW_APPROVAL_REQUIRED",
                format!("grant {op_id} is waiting for approval"),
            )
            .with_operation(op_id)
            .with_hint(format!(
                "Answer it with `sw operation answer {op_id} --once`."
            )));
        }
        let remaining_ms = deadline_ms.saturating_sub(clock.now_ms());
        if remaining_ms <= 0 {
            return Err(CliError::new(
                "SW_GRANT_TIMEOUT",
                format!("timed out waiting for delegation grant {op_id} to take effect"),
            )
            .with_operation(op_id));
        }
        let sleep_ms = GRANT_POLL_INTERVAL_MS.min(u64::try_from(remaining_ms).unwrap_or(0));
        clock.sleep_ms(sleep_ms);
        op = fetch_op(op_id)?;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

    use sw_client_cli_core::error::EXIT_OPERATION_CANCELLED;
    use sw_client_core::{HostClock, OperationRecord};

    use super::*;

    struct ManualClock {
        now_ms: AtomicI64,
        sleeps: AtomicUsize,
    }

    impl ManualClock {
        fn new(start_ms: i64) -> Self {
            Self {
                now_ms: AtomicI64::new(start_ms),
                sleeps: AtomicUsize::new(0),
            }
        }
    }

    impl HostClock for ManualClock {
        fn now_ms(&self) -> i64 {
            self.now_ms.load(Ordering::Acquire)
        }

        fn sleep_ms(&self, ms: u64) {
            self.sleeps.fetch_add(1, Ordering::AcqRel);
            let delta = i64::try_from(ms).unwrap_or(i64::MAX);
            self.now_ms.fetch_add(delta, Ordering::AcqRel);
        }
    }

    fn running_op(id: &str) -> OperationRecord {
        OperationRecord {
            id: id.to_owned(),
            state: "running".to_owned(),
            cursor: None,
            capability: None,
            authority: None,
            epoch: None,
            cancel_requested: false,
            terminal: false,
            body: "{}".to_owned(),
        }
    }

    #[test]
    fn poll_grant_respects_cancel_flag() {
        let cancel = AtomicBool::new(true);
        let clock = ManualClock::new(1_000);
        let mut fetches = 0usize;
        let err = poll_grant_operation(
            running_op("op-1"),
            "op-1",
            &cancel,
            &clock,
            GRANT_WAIT_TIMEOUT_MS,
            |_| {
                fetches += 1;
                Ok(running_op("op-1"))
            },
        )
        .expect_err("cancelled grant must fail");
        assert_eq!(err.code, "SW_OPERATION_CANCELLED");
        assert_eq!(err.status, EXIT_OPERATION_CANCELLED);
        assert_eq!(err.operation.as_deref(), Some("op-1"));
        assert_eq!(fetches, 0);
        assert_eq!(clock.sleeps.load(Ordering::Acquire), 0);
    }

    #[test]
    fn poll_grant_times_out_at_deadline() {
        let cancel = AtomicBool::new(false);
        let clock = ManualClock::new(0);
        let mut fetches = 0usize;
        let err = poll_grant_operation(running_op("op-2"), "op-2", &cancel, &clock, 60, |_| {
            fetches += 1;
            Ok(running_op("op-2"))
        })
        .expect_err("grant past deadline must time out");
        assert_eq!(err.code, "SW_GRANT_TIMEOUT");
        assert_eq!(err.operation.as_deref(), Some("op-2"));
        assert_eq!(clock.now_ms(), 60);
        assert_eq!(fetches, 3);
    }

    #[test]
    fn poll_grant_returns_on_waiting_for_time() {
        let cancel = AtomicBool::new(false);
        let clock = ManualClock::new(0);
        let body = poll_grant_operation(
            running_op("op-3"),
            "op-3",
            &cancel,
            &clock,
            GRANT_WAIT_TIMEOUT_MS,
            |id| {
                let mut op = running_op(id);
                op.state = "waiting".to_owned();
                op.body = r#"{"waiting":{"on":"time"},"decisions":["dec-1"]}"#.to_owned();
                Ok(op)
            },
        )
        .expect("waiting on time must return");
        assert_eq!(body["decisions"][0], "dec-1");
        assert_eq!(clock.now_ms(), 25);
    }
}
