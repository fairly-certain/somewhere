//! Live Docker warm pool gate (`docker_pool_test.go`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sw_contract::OperationState;
use sw_gates::cli::{CliOutput, run_cli};
use sw_gates::harness::{Harness, Options};
use sw_gates::live::docker_plan::WORLD_FILE;
use sw_gates::live::stop::{GateT, unfinished};
use sw_gates::live::timings::{format_go_duration, round_duration_ms};
use sw_gates::scorecard::quantile;
use sw_gates::wait::wait_for_every;
use sw_names::{ACCESS_GRANT_V1, MACHINE_CREATE_V1, MACHINE_STOP_V1};
use sw_tools_core::time::monotonic_elapsed;

use crate::broker_common::{
    BROKER_SOCKET, BrokerTokens, FORWARDER_LISTEN, StandIn, await_listening, broker_socket_request,
    channel_of, exec_shell, guest_image, random_token, sweep_label,
};
use crate::common::{
    TestGate, docker_live_enabled, lock_docker_live, machine_arg, start_live_stop,
    write_record_file,
};
use crate::driver::KillDriver;
use crate::engine::Engine;

const POOL_INSTANCE: &str = "forge-docker-test-pool";
const POOL_PREFIX: &str = "forge-docker-test-pool-";
const POOL_LABEL: &str = "dev.fairlycertain.somewhere.instance=forge-docker-test-pool";

const POOL_GATE_APPROVALS: &str = "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"access.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"pool.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"kernel.delegation.grant.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"agent:*\", action: \"pool.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"agent:*\", action: \"access.*\", resources: [\"*\"], scope: user}\n";

const POOL_CEILING: &str = "layer: ceiling\n\
version: 1\n\
statements:\n\
  - {id: pool-run, when: {action: [\"pool.borrow.v1\", \"pool.return.v1\", \"access.grant.v1\"]}, effect: allow}\n";

const STARTING_STATE: &str =
    "cd /root && find . -type f | sort | xargs -r md5sum | md5sum; cat /etc/machine-id 2>/dev/null";

fn in_pool(machine: &str, script: &str) -> (String, bool) {
    exec_shell(POOL_PREFIX, machine, script)
}

fn pool_members(h: &Harness) -> BTreeMap<String, Value> {
    let (status, data) = h
        .do_request("GET", "/v1/views/pool", None)
        .expect("GET /v1/views/pool");
    assert_eq!(status, 200, "the pool View: {status}");
    let view: Value = serde_json::from_slice(&data).expect("decode pool View");
    let mut members = BTreeMap::new();
    if let Some(rows) = view.get("rows").and_then(Value::as_array) {
        for row in rows {
            if let Some(cur) = row.get("current")
                && cur.get("kind").and_then(Value::as_str) == Some("member")
                && let Some(machine) = cur.get("machine").and_then(Value::as_str)
            {
                members.insert(machine.to_owned(), cur.clone());
            }
        }
    }
    members
}

fn until_member(h: &Harness, machine: &str, state: &str, limit: Duration) -> (Duration, bool) {
    let start = monotonic_elapsed();
    let ok = wait_for_every(limit, Duration::from_millis(100), || {
        pool_members(h)
            .get(machine)
            .and_then(|m| m.get("state"))
            .and_then(Value::as_str)
            == Some(state)
    });
    (monotonic_elapsed().saturating_sub(start), ok)
}

#[test]
fn test_agent_runs_borrow_and_return_warm_pool_machines_on_the_live_engine() {
    if !docker_live_enabled() {
        eprintln!("skip: SOMEWHERE_DOCKER_LIVE=1 runs pools against this host's Docker engine");
        return;
    }
    let gate =
        TestGate::new("test_agent_runs_borrow_and_return_warm_pool_machines_on_the_live_engine");
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_agent_runs_borrow_and_return_warm_pool_machines_on_the_live_engine",
    );
    let _lock = lock_docker_live();
    let e = Engine::new();
    sweep_label(&e, POOL_LABEL);
    let e_clean = e.clone();
    stop.own(
        format!("every container, image and volume labelled {POOL_INSTANCE}"),
        move || {
            sweep_label(&e_clean, POOL_LABEL);
            true
        },
    );

    let rows_slot = Arc::new(Mutex::new(Vec::<String>::new()));
    let measures_slot = Arc::new(Mutex::new(Vec::<String>::new()));
    let finished_slot = Arc::new(AtomicBool::new(false));
    let rows_c = Arc::clone(&rows_slot);
    let measures_c = Arc::clone(&measures_slot);
    let fin_c = Arc::clone(&finished_slot);
    let rec_gate = Arc::clone(&gate);
    let rec_stop = stop.clone();
    gate.cleanup(Box::new(move || {
        let rows = rows_c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let measures = measures_c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let done = fin_c.load(Ordering::Acquire);
        let mut table = format!(
            "| Row | What happened | Verdict |\n| --- | --- | --- |\n{}\n\n{}\n",
            rows.join("\n"),
            measures.join("\n")
        );
        let ended = unfinished(Some(&rec_stop), done);
        if !ended.is_empty() {
            table.push_str(&format!(
                "\nNot run: the gate {ended} after the rows above.\n"
            ));
        }
        rec_gate.logf(format!("pools on the live engine:\n{table}"));
        if let Ok(path) = std::env::var("SOMEWHERE_DOCKER_POOL_RECORD")
            && !path.is_empty()
            && let Err(err) = write_record_file(Path::new(&path), table.as_bytes())
        {
            rec_gate.errorf(format!("write the record: {err}"));
        }
    }));

    let row = |name: &str, what: &str, ok: bool| {
        let verdict = if ok { "pass" } else { "FAIL" };
        if !ok {
            gate.errorf(format!("{name}: {what}"));
        }
        rows_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(format!(
                "| {name} | {} | {verdict} |",
                what.replace('|', "/")
            ));
    };

    let tokens = BrokerTokens {
        gitlab: random_token("glpat-d3-"),
        basic_api: random_token("basicAPI-d3-"),
        proget: random_token("proget-d3-"),
        model: random_token("sk-d3-"),
    };
    StandIn::with_server(tokens.clone(), |server| {
        let image = guest_image();
        let config = format!(
            "fleet:\n  local_name: gate\ninstances:\n  - id: {POOL_INSTANCE}\n    kind: docker\n    configuration:\n      image: {image}\n      prefix: {POOL_PREFIX}\n      command: [\"sh\", \"-c\", \"trap 'exit 0' TERM; while true; do sleep 1; done\"]\n      stop_grace_seconds: 2\n"
        );
        let access = format!(
            "roots: ca.pem\ndestinations:\n  - {{name: gitlab, base: {url}/gitlab, account: SOMEWHERE_D3_GITLAB, credential: {{basic: {{user: oauth2}}}}, methods: [GET, POST], paths: [/]}}\n",
            url = server.url
        );
        let pools = format!(
            "pools:\n  - {{name: eval, instance: {POOL_INSTANCE}, source: docker/seed, size: 2}}\n"
        );
        let mut files = BTreeMap::new();
        files.insert(
            ".config/somewhere/ca.pem".to_owned(),
            String::from_utf8_lossy(&server.ca).into_owned(),
        );
        files.insert(
            ".config/somewhere/ceilings/pool-run.yaml".to_owned(),
            POOL_CEILING.to_owned(),
        );
        files.insert(".config/somewhere/access.yaml".to_owned(), access);
        files.insert(".config/somewhere/pools.yaml".to_owned(), pools);
        files.insert(WORLD_FILE.to_owned(), "{}".to_owned());

        let h = Harness::start(
            "docker-pool",
            Options {
                config,
                docker_bundle: true,
                approvals: Some(POOL_GATE_APPROVALS.to_owned()),
                files,
                env: vec![("SOMEWHERE_D3_GITLAB".to_owned(), tokens.gitlab)],
                ..Options::default()
            },
        );
        let mut d = KillDriver::new(Arc::clone(&gate), h, e, Some(stop));
        let intents = tempfile::tempdir().expect("intents tempdir");

        let grant = |h: &Harness, run: &str, expires: &str| -> String {
            let principal = format!("agent:claude/{run}");
            let r = run_cli(
                h,
                intents.path(),
                &[
                    "agent",
                    "grant",
                    "--ceiling",
                    "pool-run",
                    "--expires",
                    expires,
                    "--run",
                    &principal,
                ],
            );
            let parsed: Value = serde_json::from_str(&r.stdout).unwrap_or_else(|e| {
                panic!("forge agent grant {run}: {e}\n{}{}", r.stdout, r.stderr)
            });
            parsed
                .get("delegation")
                .and_then(|d| d.get("granted_by"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| panic!("forge agent grant {run} missing granted_by"))
                .to_owned()
        };

        let borrow_times: Mutex<Vec<Duration>> = Mutex::new(Vec::new());
        let borrow = |h: &Harness, delegation: &str, extra: &[&str]| -> (Value, CliOutput) {
            let mut args = vec![
                "pool",
                "borrow",
                "eval",
                "--delegation",
                delegation,
                "-o",
                "json",
            ];
            args.extend_from_slice(extra);
            let start = monotonic_elapsed();
            let r = run_cli(h, intents.path(), &args);
            let mut val = Value::Null;
            if r.success()
                && let Ok(parsed) = serde_json::from_str::<Value>(&r.stdout)
            {
                borrow_times
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(monotonic_elapsed().saturating_sub(start));
                val = parsed;
            }
            (val, r)
        };

        // Seed machine.
        let create_seed = d.run("create-seed", MACHINE_CREATE_V1, &machine_arg("seed"));
        assert_eq!(create_seed.state, OperationState::Succeeded, "create seed");
        assert!(
            in_pool("seed", "echo clean >/root/clean").1,
            "seed clean file"
        );
        let stop_seed = d.run("stop-seed", MACHINE_STOP_V1, &machine_arg("seed"));
        assert_eq!(stop_seed.state, OperationState::Succeeded, "stop seed");

        let start = monotonic_elapsed();
        let r = run_cli(
            &d.h,
            intents.path(),
            &["pool", "fill", "eval", "--key", "fill-eval"],
        );
        let filled = monotonic_elapsed().saturating_sub(start);
        let members = pool_members(&d.h);
        let first = format!("{POOL_INSTANCE}/eval-1");
        let second = format!("{POOL_INSTANCE}/eval-2");
        let cp1 = members
            .get(&first)
            .and_then(|m| m.get("checkpoint"))
            .and_then(Value::as_str);
        let cp2 = members
            .get(&second)
            .and_then(|m| m.get("checkpoint"))
            .and_then(Value::as_str);
        row(
            "forge pool fill makes two warm members, each with a clean checkpoint of its own",
            &format!(
                "{} in {}; members {}",
                r.stdout.trim(),
                format_go_duration(round_duration_ms(filled)),
                members.len()
            ),
            r.success() && members.len() == 2 && cp1.is_some() && cp2.is_some() && cp1 != cp2,
        );
        measures_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(format!(
                "A fill of two members from a stopped seed took {}.",
                format_go_duration(round_duration_ms(filled))
            ));
        assert!(
            until_member(&d.h, &first, "free", Duration::from_secs(120)).1,
            "eval-1 never stood free"
        );

        // Row 1: borrow a warm member within seconds.
        let run_a = grant(&d.h, "run-a", "1h");
        let (a, r) = borrow(&d.h, &run_a, &["--member", "docker/eval-1"]);
        let borrow_a = a
            .get("borrow")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let (clean, answered) = in_pool("eval-1", &format!("{STARTING_STATE}; cat /root/clean"));
        let first_borrow_dur = borrow_times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .first()
            .copied()
            .unwrap_or(Duration::ZERO);
        row(
            "an agent run borrows a warm machine within seconds, and it runs and answers",
            &format!(
                "{a} in {}; the member answers: {}",
                format_go_duration(round_duration_ms(first_borrow_dur)),
                clean.split_whitespace().collect::<Vec<_>>().join(" "),
            ),
            r.success()
                && a["member"] == first
                && !borrow_a.is_empty()
                && first_borrow_dur < Duration::from_secs(10)
                && answered
                && clean.contains("clean"),
        );

        // Row 2: two runs never hold the same member, before and after a restart.
        let run_b = grant(&d.h, "run-b", "1h");
        let (_, r1) = borrow(&d.h, &run_b, &["--member", "docker/eval-1"]);
        let refused = format!("{} {} {:?}", r1.stdout, r1.stderr, r1.err)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        d.restart(&json!({}));
        let (_, again) = borrow(
            &d.h,
            &run_b,
            &["--member", "docker/eval-1", "--key", "run-b-after-restart"],
        );
        let refused_again = format!("{} {} {:?}", again.stdout, again.stderr, again.err)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let (other, r2) = borrow(&d.h, &run_b, &[]);
        let other_member = other.get("member").and_then(Value::as_str).unwrap_or("");
        row(
            "two runs never hold the same machine, including across a daemon restart",
            &format!(
                "before: {refused}; after the restart: {refused_again}; run-b took {other_member} instead"
            ),
            !r1.success() && !again.success() && r2.success() && other_member == second,
        );
        if let Some(borrow_b) = other.get("borrow").and_then(Value::as_str)
            && !borrow_b.is_empty()
        {
            let ret = run_cli(
                &d.h,
                intents.path(),
                &["pool", "return", borrow_b, "--delegation", &run_b],
            );
            if !ret.success() {
                gate.errorf(format!("run-b's return: {:?} {}", ret.err, ret.stderr));
            }
        }

        // Row 3: grant GitLab, clone through broker, return member.
        let r = run_cli(
            &d.h,
            intents.path(),
            &[
                "mcp",
                "call",
                ACCESS_GRANT_V1,
                r#"{"machine": "docker/eval-1", "destination": "gitlab"}"#,
                "--key",
                "run-a-gitlab",
                "--delegation",
                &run_a,
            ],
        );
        let _ = in_pool(
            "eval-1",
            &format!("sw-guestd --forward-broker {BROKER_SOCKET} >/dev/null 2>&1 &"),
        );
        await_listening(FORWARDER_LISTEN, || {
            in_pool("eval-1", "cat /proc/net/tcp").0
        });
        let (out, cloned) = in_pool(
            "eval-1",
            "git clone -q http://127.0.0.1:7700/gitlab/group/repo.git /root/repo && cat /root/repo/README && echo dirty >/root/run-state",
        );
        row(
            "the run uses a brokered destination from its member",
            &format!("grant: {:?}; clone: {}", r.err, out.trim()),
            r.success() && cloned && out.contains("brokered"),
        );

        let start = monotonic_elapsed();
        let r = run_cli(
            &d.h,
            intents.path(),
            &["pool", "return", &borrow_a, "--delegation", &run_a],
        );
        let returned = monotonic_elapsed().saturating_sub(start);
        let (reset_in, free) = until_member(&d.h, &first, "free", Duration::from_secs(180));
        measures_slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(format!(
            "From the return to the member free again, revoked and reverted: {} (the return itself {}).",
            format_go_duration(round_duration_ms(returned + reset_in)),
            format_go_duration(round_duration_ms(returned)),
        ));

        // Row 4: member reset, grant revoked, files restored.
        let channel = channel_of(&d.h, POOL_INSTANCE, "eval-1");
        let (code, body) =
            broker_socket_request(&channel, "GET", "/gitlab/api/v4/user", &[], Some(b"{}"));
        let (_, access_data) =
            d.h.do_request("GET", "/v1/views/access", None)
                .expect("GET /v1/views/access");
        let access: Value = serde_json::from_slice(&access_data).expect("access View");
        let key = format!("grant:machine:{first}/gitlab");
        let revoked = access["rows"]
            .as_array()
            .expect("access rows")
            .iter()
            .any(|row| row["current"]["key"] == key && row["current"]["state"] == "revoked");
        let (after, _) = in_pool("eval-1", &format!("{STARTING_STATE}; ls /root"));
        row(
            "the run ends and the machine resets to its clean checkpoint, with the run's grant revoked",
            &format!(
                "return {:?}; free after {}; a request from it: {code} {}; grant revoked: {revoked}; /root now: {}",
                r.err,
                format_go_duration(round_duration_ms(reset_in)),
                body.trim(),
                after.split_whitespace().collect::<Vec<_>>().join(" "),
            ),
            r.success()
                && free
                && code == 403
                && body.contains("SW_ACCESS_NOT_GRANTED")
                && revoked
                && !after.contains("run-state")
                && !after.contains("repo"),
        );

        // Row 5: second run sees identical starting state.
        let run_c = grant(&d.h, "run-c", "1h");
        let (c, r) = borrow(&d.h, &run_c, &["--member", "docker/eval-1"]);
        let (reused, _) = in_pool("eval-1", &format!("{STARTING_STATE}; cat /root/clean"));
        let c_member = c.get("member").and_then(Value::as_str).unwrap_or("");
        row(
            "a second run borrows the reset machine and finds the first run's starting state",
            &format!(
                "{c_member}; first: {}; second: {}",
                clean.split_whitespace().collect::<Vec<_>>().join(" "),
                reused.split_whitespace().collect::<Vec<_>>().join(" "),
            ),
            r.success() && c_member == first && reused == clean,
        );
        if let Some(borrow_c) = c.get("borrow").and_then(Value::as_str)
            && !borrow_c.is_empty()
        {
            let _ = run_cli(
                &d.h,
                intents.path(),
                &["pool", "return", borrow_c, "--delegation", &run_c],
            );
        }
        assert!(
            until_member(&d.h, &second, "free", Duration::from_secs(180)).1,
            "eval-2 never stood free again"
        );

        // Row 6: expired delegation returns its member automatically.
        let run_d = grant(&d.h, "run-d", "20s");
        let (dd, r) = borrow(&d.h, &run_d, &["--member", "docker/eval-2"]);
        let borrow_d = dd
            .get("borrow")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let start = monotonic_elapsed();
        let (_, back) = until_member(&d.h, &second, "resetting", Duration::from_secs(120));
        let ended = monotonic_elapsed().saturating_sub(start);
        let (free_again, freed) = until_member(&d.h, &second, "free", Duration::from_secs(180));
        let borrow_op: Value =
            d.h.do_request("GET", &format!("/v1/operations/{borrow_d}"), None)
                .ok()
                .and_then(|(_, data)| serde_json::from_slice(&data).ok())
                .unwrap_or(Value::Null);
        let op_state = borrow_op.get("state").and_then(Value::as_str).unwrap_or("");
        let op_err = borrow_op
            .get("result")
            .and_then(|r| r.get("error"))
            .unwrap_or(&Value::Null);
        row(
            "an expired delegation returns its machine without a person acting",
            &format!(
                "borrow {borrow_d} lent: {}; it ended {op_state} {op_err} {} after the borrow, and the member stood free {} later",
                r.success(),
                format_go_duration(Duration::from_secs(ended.as_secs())),
                format_go_duration(round_duration_ms(free_again)),
            ),
            r.success() && !borrow_d.is_empty() && back && freed && op_state == "failed",
        );
        let collected_borrows = borrow_times
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        measures_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(format!(
                "forge pool borrow, to the member lent, over {} borrows: p50 {}, max {}.",
                collected_borrows.len(),
                format_go_duration(quantile(&collected_borrows, 0.5)),
                format_go_duration(quantile(&collected_borrows, 1.0)),
            ));
        measures_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(format!(
                "The stand-in served gitlab {} requests.",
                server.count("gitlab")
            ));
    });
    finished_slot.store(true, Ordering::Release);
    gate.finish();
}
