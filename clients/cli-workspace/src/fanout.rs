//! `sw fanout` command: parallel remote job fanout over schema-valid machine ops.

use std::time::Duration;

use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};
use sw_client_cli_core::context::CliCtx;
use sw_client_cli_core::error::{CliError, CliResult};

use crate::helpers::{
    emit_structured_or, extract_op_result, open_daemon, opt_str, parse_timeout_arg,
    submit_and_follow_json, submit_typed_and_follow_json, submit_typed_and_follow_json_timeout,
    writeln_err, writeln_out,
};

const DEFAULT_FANOUT_MACHINES: usize = 4;
const MAX_FANOUT_MACHINES: usize = 64;

/// Builds the `sw fanout` clap command.
pub fn command() -> Command {
    Command::new("fanout")
        .about("Split a job over many machines and collect the files")
        .arg(
            Arg::new("machines")
                .long("machines")
                .value_parser(clap::value_parser!(usize))
                .default_value("4"),
        )
        .arg(Arg::new("provider").long("provider"))
        .arg(
            Arg::new("memory-mib")
                .long("memory-mib")
                .value_parser(clap::value_parser!(u32)),
        )
        .arg(Arg::new("jobs").long("jobs").required(true))
        .arg(Arg::new("sync").long("sync"))
        .arg(
            Arg::new("include")
                .long("include")
                .action(ArgAction::Append),
        )
        .arg(Arg::new("setup").long("setup"))
        .arg(
            Arg::new("collect")
                .long("collect")
                .action(ArgAction::Append),
        )
        .arg(Arg::new("out").long("out"))
        .arg(Arg::new("logs").long("logs"))
        .arg(
            Arg::new("retries")
                .long("retries")
                .value_parser(clap::value_parser!(usize))
                .default_value("1"),
        )
        .arg(Arg::new("timeout").long("timeout").default_value("8m"))
        .arg(
            Arg::new("setup-timeout")
                .long("setup-timeout")
                .default_value("15m"),
        )
        .arg(Arg::new("name").long("name").conflicts_with("reuse"))
        .arg(Arg::new("reuse").long("reuse"))
        .arg(Arg::new("keep").long("keep").action(ArgAction::SetTrue))
        .arg(
            Arg::new("no-wait")
                .long("no-wait")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("no-copies")
                .long("no-copies")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("allow-payg")
                .long("allow-payg")
                .action(ArgAction::SetTrue),
        )
        .arg(Arg::new("command").last(true).required(true).num_args(1..))
}

/// Parses a fanout `--jobs` expression such as `"0-5"`, `"001-003"`, or `"1,4,intro"`.
pub fn parse_jobs(spec: &str) -> CliResult<Vec<String>> {
    let s = spec.trim();
    if s.is_empty() {
        return Err(CliError::new("SW_USAGE", "--jobs cannot be empty"));
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((left, right)) = tok.split_once('-')
            && left.bytes().all(|b| b.is_ascii_digit())
            && right.bytes().all(|b| b.is_ascii_digit())
            && !left.is_empty()
            && !right.is_empty()
        {
            let start = left
                .parse::<usize>()
                .map_err(|_| CliError::new("SW_USAGE", format!("invalid job range {tok:?}")))?;
            let end = right
                .parse::<usize>()
                .map_err(|_| CliError::new("SW_USAGE", format!("invalid job range {tok:?}")))?;
            if end < start {
                return Err(CliError::new(
                    "SW_USAGE",
                    format!("job range {tok:?} is descending"),
                ));
            }
            let width = if left.starts_with('0') && left.len() > 1 {
                left.len()
            } else {
                0
            };
            for n in start..=end {
                if width > 0 {
                    out.push(format!("{n:0width$}"));
                } else {
                    out.push(n.to_string());
                }
            }
        } else {
            out.push(tok.to_owned());
        }
    }
    if out.is_empty() {
        return Err(CliError::new("SW_USAGE", "--jobs produced zero jobs"));
    }
    Ok(out)
}

/// Builds a schema-valid `machine.exec.v1` payload for one fanout job.
///
/// Passes `SW_JOB` through `env` inside `argv` because `machine.exec.v1` enforces
/// `additionalProperties: false` and has no top-level `env` or `timeout_secs` fields.
fn build_exec_payload(
    target: &str,
    command: &[String],
    job: &str,
    timeout: Duration,
) -> sw_intent_types::machines::MachineExec {
    let mut argv = Vec::with_capacity(command.len() + 2);
    argv.push("env".to_owned());
    argv.push(format!("SW_JOB={job}"));
    for arg in command {
        argv.push(arg.replace("{n}", job));
    }
    sw_intent_types::machines::MachineExec {
        machine: target.to_owned(),
        argv,
        timeout_seconds: Some(timeout.as_secs().max(1)),
        ..sw_intent_types::machines::MachineExec::default()
    }
}

/// Builds a schema-valid `machine.exec.v1` payload for a fanout `--setup` command.
fn build_setup_payload(
    target: &str,
    setup_cmd: &str,
    setup_timeout: Duration,
) -> sw_intent_types::machines::MachineExec {
    sw_intent_types::machines::MachineExec {
        machine: target.to_owned(),
        argv: vec!["sh".to_owned(), "-c".to_owned(), setup_cmd.to_owned()],
        timeout_seconds: Some(setup_timeout.as_secs().max(1)),
        ..sw_intent_types::machines::MachineExec::default()
    }
}

/// Executes `sw fanout`.
pub fn run(ctx: &mut CliCtx<'_>, matches: &ArgMatches) -> CliResult<()> {
    let jobs_raw = matches
        .get_one::<String>("jobs")
        .map(String::as_str)
        .unwrap_or("");
    let jobs = parse_jobs(jobs_raw)?;
    let requested_machines = matches
        .get_one::<usize>("machines")
        .copied()
        .unwrap_or(DEFAULT_FANOUT_MACHINES);
    if !(1..=MAX_FANOUT_MACHINES).contains(&requested_machines) {
        return Err(CliError::new(
            "SW_USAGE",
            format!("--machines must be between 1 and {MAX_FANOUT_MACHINES}"),
        ));
    }
    let timeout = parse_timeout_arg(
        matches
            .get_one::<String>("timeout")
            .map(String::as_str)
            .unwrap_or("8m"),
    )?;
    let setup_timeout = parse_timeout_arg(
        matches
            .get_one::<String>("setup-timeout")
            .map(String::as_str)
            .unwrap_or("15m"),
    )?;
    let collect: Vec<String> = matches
        .get_many::<String>("collect")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    let out_dir = opt_str(matches, "out");
    if !collect.is_empty() || out_dir.is_some() {
        return Err(CliError::new(
            "SW_FANOUT_UNSUPPORTED",
            "--collect and --out are not supported by `sw fanout` over machine.exec.v1; pull files separately with `sw fs pull` or `sw machine cp`",
        ));
    }
    if opt_str(matches, "sync").is_some() {
        return Err(CliError::new(
            "SW_FANOUT_UNSUPPORTED",
            "--sync is not supported by `sw fanout` over machine.exec.v1; upload files separately with `sw fs push` or `sw dev sync`",
        ));
    }
    let setup_cmd = opt_str(matches, "setup").map(str::to_owned);
    let command: Vec<String> = matches
        .get_many::<String>("command")
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    if jobs.len() > 1 {
        let joined = command.join(" ");
        if !joined.contains("{n}") && !joined.contains("SW_JOB") {
            return Err(CliError::new(
                "SW_USAGE",
                "the command holds neither {n} nor $SW_JOB, so every job would do the same",
            ));
        }
    }

    let prefix = opt_str(matches, "reuse")
        .or_else(|| opt_str(matches, "name"))
        .unwrap_or("fan")
        .to_owned();
    let provider = opt_str(matches, "provider").map(str::to_owned);
    let keep = matches.get_flag("keep");
    let no_wait = matches.get_flag("no-wait");
    let machine_count = requested_machines.min(jobs.len());

    let client = open_daemon(ctx)?;
    let mut machines = Vec::with_capacity(machine_count);
    let run_result: CliResult<Vec<Value>> = (|| {
        for idx in 0..machine_count {
            let name = format!("{prefix}-{idx}");
            let m_ref = match provider.as_deref() {
                Some(p) if !p.is_empty() => format!("{p}/{name}"),
                _ => name,
            };
            let mut create_args = json!({ "machine": m_ref, "no_credentials": true });
            if let Some(p) = &provider {
                create_args["instance"] = json!(p);
            }
            if let Some(mem) = matches.get_one::<u32>("memory-mib") {
                create_args["memory_mib"] = json!(mem);
            }
            let _ = submit_and_follow_json(
                ctx,
                &client,
                sw_names::MACHINE_CREATE_V1,
                &create_args,
                None,
                false,
            )?;
            machines.push(m_ref.clone());
            if let Some(ref cmd) = setup_cmd {
                let setup_args = build_setup_payload(&m_ref, cmd, setup_timeout);
                let (setup_op, _) = submit_typed_and_follow_json_timeout(
                    ctx,
                    &client,
                    &setup_args,
                    None,
                    false,
                    Some(setup_timeout),
                )?;
                let setup_res = extract_op_result(&setup_op);
                let setup_status = setup_res.get("status").and_then(Value::as_i64).unwrap_or(0);
                if setup_status != 0 {
                    let stderr = setup_res
                        .get("stderr")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let msg = if stderr.trim().is_empty() {
                        format!("fanout setup on {m_ref} exited with status {setup_status}")
                    } else {
                        format!("fanout setup on {m_ref} failed: {}", stderr.trim())
                    };
                    return Err(CliError::new("SW_FANOUT_SETUP_FAILED", msg)
                        .with_exit_code(setup_status as i32));
                }
            }
        }

        let mut results = Vec::new();
        for (idx, job) in jobs.iter().enumerate() {
            let target = &machines[idx % machines.len()];
            let exec_args = build_exec_payload(target, &command, job, timeout);
            let (op, _) = submit_typed_and_follow_json_timeout(
                ctx,
                &client,
                &exec_args,
                None,
                false,
                Some(timeout),
            )?;
            let res = extract_op_result(&op);
            let status = res.get("status").and_then(Value::as_i64).unwrap_or(0);
            results.push(json!({
                "job": job,
                "machine": target,
                "status": status,
                "operation": op.id,
            }));
        }
        Ok(results)
    })();

    let mut cleanup_errors: Vec<Value> = Vec::new();
    if !keep {
        for m in &machines {
            let del_args = sw_intent_types::machines::MachineDelete {
                machine: m.clone(),
                force: true,
                ..sw_intent_types::machines::MachineDelete::default()
            };
            if let Err(err) = submit_typed_and_follow_json(ctx, &client, &del_args, None, no_wait) {
                let _ = writeln_err(ctx, &format!("fanout cleanup failed for {m}: {err}"));
                cleanup_errors.push(json!({ "machine": m, "error": err.to_string() }));
            }
        }
    }

    let results = match run_result {
        Ok(r) => r,
        Err(err) => {
            if !cleanup_errors.is_empty() {
                return Err(err.with_details(json!({
                    "prefix": prefix,
                    "machines": machines,
                    "cleanup_errors": cleanup_errors,
                })));
            }
            return Err(err);
        }
    };

    if !cleanup_errors.is_empty() {
        return Err(CliError::new(
            "SW_FANOUT_CLEANUP_FAILED",
            format!(
                "failed to delete {} fanout machine(s)",
                cleanup_errors.len()
            ),
        )
        .with_details(json!({
            "prefix": prefix,
            "machines": machines,
            "jobs": results,
            "cleanup_errors": cleanup_errors,
        })));
    }

    let summary = json!({
        "prefix": prefix,
        "machines": machines,
        "jobs": results,
        "kept": keep,
        "cleanup_errors": cleanup_errors,
    });
    emit_structured_or(ctx, &summary, |ctx| {
        writeln_out(
            ctx,
            &format!(
                "Fanout {prefix}: completed {} job(s) across {} machine(s)",
                jobs.len(),
                machines.len()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn machine_exec_allowed_keys() -> BTreeSet<String> {
        let schema_doc: Value = serde_json::from_str(include_str!(
            "../../../families/machines/tests/schemas.json"
        ))
        .expect("parse schemas.json");
        let entry = schema_doc
            .as_array()
            .expect("schemas array")
            .iter()
            .find(|e| e["name"] == sw_names::MACHINE_EXEC_V1)
            .expect("machine.exec.v1 schema");
        let input: Value =
            serde_json::from_str(entry["input"].as_str().expect("input string")).expect("input");
        assert_eq!(input["additionalProperties"], false);
        input["properties"]
            .as_object()
            .expect("properties")
            .keys()
            .cloned()
            .collect()
    }

    #[test]
    fn build_exec_and_setup_payloads_match_machine_exec_schema() {
        let allowed = machine_exec_allowed_keys();
        let exec = serde_json::to_value(build_exec_payload(
            "docker/fan-0",
            &["echo".to_owned(), "{n}".to_owned()],
            "7",
            Duration::from_secs(42),
        ))
        .expect("encode exec");
        let exec_keys: BTreeSet<String> =
            exec.as_object().expect("object").keys().cloned().collect();
        for key in &exec_keys {
            assert!(
                allowed.contains(key),
                "exec payload emitted forbidden key {key:?}; allowed={allowed:?}"
            );
        }
        assert_eq!(exec["machine"], "docker/fan-0");
        assert_eq!(exec["argv"], json!(["env", "SW_JOB=7", "echo", "7"]));
        assert_eq!(exec["timeout_seconds"], 42);
        for forbidden in [
            "timeout_secs",
            "env",
            "guest_helper_b64",
            "setup_timeout_secs",
            "setup",
            "sync_files",
            "sync_sha256",
        ] {
            assert!(!exec_keys.contains(forbidden));
        }

        let setup = serde_json::to_value(build_setup_payload(
            "docker/fan-0",
            "apt-get update",
            Duration::from_secs(90),
        ))
        .expect("encode setup");
        let setup_keys: BTreeSet<String> =
            setup.as_object().expect("object").keys().cloned().collect();
        for key in &setup_keys {
            assert!(
                allowed.contains(key),
                "setup payload emitted forbidden key {key:?}; allowed={allowed:?}"
            );
        }
        assert_eq!(setup["argv"], json!(["sh", "-c", "apt-get update"]));
        assert_eq!(setup["timeout_seconds"], 90);
    }

    #[test]
    fn fanout_surfaces_cleanup_errors_and_sends_valid_exec_payload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = crate::tests_dev::MockDaemon::start(
            dir.path(),
            "fanout.sock",
            vec![json!({
                "machine": "docker/fan-0",
                "provider_instance": "docker",
                "fleet": { "name": "fan-0", "provider": "docker" },
                "observed": "running"
            })],
        );
        srv.fail_capability_after(sw_names::MACHINE_DELETE_V1, 0);
        let runner: std::sync::Arc<dyn sw_client_cli_core::process::CommandRunner> =
            std::sync::Arc::new(crate::tests_dev::FakeGitRunner {
                repo_root: dir.path().to_path_buf(),
                git_dir: dir.path().join(".git"),
                head_sha: "abc".to_owned(),
                worktrees: Vec::new(),
            });
        let (res, _, _) = crate::tests_dev::run_with_runner(
            crate::plumbing_commands(),
            &[
                "sw",
                "fanout",
                "--machines",
                "1",
                "--jobs",
                "1",
                "--timeout",
                "15s",
                "--provider",
                "docker",
                "--",
                "echo",
                "{n}",
            ],
            srv.paths.clone(),
            sw_client_cli_core::output::Format::Json,
            runner,
            &[],
            false,
        );
        let err = res.expect_err("cleanup failure must return error");
        assert_eq!(err.code, "SW_FANOUT_CLEANUP_FAILED");
        let intents = srv.captured_intents();
        assert_eq!(intents.len(), 3);
        assert_eq!(intents[0].0, sw_names::MACHINE_CREATE_V1);
        assert_eq!(intents[1].0, sw_names::MACHINE_EXEC_V1);
        assert_eq!(intents[2].0, sw_names::MACHINE_DELETE_V1);

        let allowed = machine_exec_allowed_keys();
        for k in intents[1].1.as_object().expect("exec args").keys() {
            assert!(allowed.contains(k), "forbidden exec key {k:?}");
        }
    }

    #[test]
    fn fanout_collect_and_out_fail_closed_before_allocation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = crate::tests_dev::MockDaemon::start(dir.path(), "fanout-collect.sock", vec![]);
        let runner: std::sync::Arc<dyn sw_client_cli_core::process::CommandRunner> =
            std::sync::Arc::new(crate::tests_dev::FakeGitRunner {
                repo_root: dir.path().to_path_buf(),
                git_dir: dir.path().join(".git"),
                head_sha: "abc".to_owned(),
                worktrees: Vec::new(),
            });
        for extra in [
            vec!["--collect", "out.bin"],
            vec!["--out", "/tmp/out"],
            vec!["--collect", "out.bin", "--out", "/tmp/out"],
        ] {
            let mut argv = vec!["sw", "fanout", "--machines", "1", "--jobs", "1"];
            argv.extend(extra);
            argv.extend(["--", "echo", "{n}"]);
            let (res, _, _) = crate::tests_dev::run_with_runner(
                crate::plumbing_commands(),
                &argv,
                srv.paths.clone(),
                sw_client_cli_core::output::Format::Json,
                std::sync::Arc::clone(&runner),
                &[],
                false,
            );
            let err = res.expect_err("collect/out must fail closed");
            assert_eq!(err.code, "SW_FANOUT_UNSUPPORTED", "argv={argv:?}");
        }
        assert!(srv.captured_intents().is_empty());
    }

    #[test]
    fn fanout_setup_failure_and_partial_create_failure_always_cleanup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let srv = crate::tests_dev::MockDaemon::start(dir.path(), "fanout-setup.sock", vec![]);
        srv.set_exec_result(json!({ "status": 7, "stdout": "", "stderr": "setup boom\n" }));
        let runner: std::sync::Arc<dyn sw_client_cli_core::process::CommandRunner> =
            std::sync::Arc::new(crate::tests_dev::FakeGitRunner {
                repo_root: dir.path().to_path_buf(),
                git_dir: dir.path().join(".git"),
                head_sha: "abc".to_owned(),
                worktrees: Vec::new(),
            });
        let (res, _, _) = crate::tests_dev::run_with_runner(
            crate::plumbing_commands(),
            &[
                "sw",
                "fanout",
                "--machines",
                "1",
                "--jobs",
                "1",
                "--provider",
                "docker",
                "--setup",
                "exit 7",
                "--",
                "echo",
                "{n}",
            ],
            srv.paths.clone(),
            sw_client_cli_core::output::Format::Json,
            std::sync::Arc::clone(&runner),
            &[],
            false,
        );
        let err = res.expect_err("setup failure must return error");
        assert_eq!(err.code, "SW_FANOUT_SETUP_FAILED");
        let intents = srv.captured_intents();
        assert_eq!(intents.len(), 3);
        assert_eq!(intents[0].0, sw_names::MACHINE_CREATE_V1);
        assert_eq!(intents[1].0, sw_names::MACHINE_EXEC_V1);
        assert_eq!(intents[2].0, sw_names::MACHINE_DELETE_V1);

        let srv2 = crate::tests_dev::MockDaemon::start(dir.path(), "fanout-partial.sock", vec![]);
        srv2.fail_capability_after(sw_names::MACHINE_CREATE_V1, 1);
        let (res2, _, _) = crate::tests_dev::run_with_runner(
            crate::plumbing_commands(),
            &[
                "sw",
                "fanout",
                "--machines",
                "2",
                "--jobs",
                "1-2",
                "--provider",
                "docker",
                "--",
                "echo",
                "{n}",
            ],
            srv2.paths.clone(),
            sw_client_cli_core::output::Format::Json,
            runner,
            &[],
            false,
        );
        assert!(res2.is_err(), "second create failure must return error");
        let intents2 = srv2.captured_intents();
        assert_eq!(intents2.len(), 3);
        assert_eq!(intents2[0].0, sw_names::MACHINE_CREATE_V1);
        assert_eq!(intents2[1].0, sw_names::MACHINE_CREATE_V1);
        assert_eq!(intents2[2].0, sw_names::MACHINE_DELETE_V1);
        assert_eq!(intents2[2].1["machine"], "docker/fan-0");
    }
}
