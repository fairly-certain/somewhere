//! Live Firecracker Track D kill gate and brokered guest access gate (`firecracker_trackd_test.go`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sw_contract::{Operation, OperationState};
use sw_gates::cli::run_cli;
use sw_gates::harness::{Harness, Options, require_binary};
use sw_gates::live::firecracker_reads::{FcRuntime, append_retried_to_engine};
use sw_gates::live::firecracker_run::{
    O6_SOCKET, TD_BROKER, TD_FORK_EVERY, TdCapture, TdScenario, TdState, TdTruth, fc_trackd_gate,
    td_machine_for, td_scenarios, truth_for,
};
use sw_gates::live::run::{KillResult, all_passed};
use sw_gates::live::stop::{GateT, unfinished};
use sw_gates::live::timings::{KillRow, timed};
use sw_names::{ACCESS_GRANT_V1, ACCESS_REVOKE_V1, MACHINE_CHECKPOINT_V1, MACHINE_FORK_V1};
use sw_tools_core::time::monotonic_elapsed;

use crate::common::{
    DrainOnDrop, TestGate, WORLD_FILE, boundaries_path, firecracker_live_enabled, random_token,
    recorded_boundaries, start_live_stop, write_record_file,
};
use crate::runtime::{
    FORWARDER_LISTEN, FcDriver, await_listening, destroy_copy, guest_run, installed_forge,
    lock_firecracker_gate, lock_firecracker_machine, make_machine, observed_by_name, ours,
    read_track_d_state, remove_machine, require_track_d, start_firecracker_scenario,
    start_request_id, td_config, with_plan_firecracker_run,
};
use crate::stand_in::GitLabStandIn;

const BROKER_APPROVALS: &str = "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"access.*\", resources: [\"*\"], scope: user}\n\
- {principal: \"*@*\", action: \"kernel.delegation.grant.*\", resources: [\"*\"], scope: user}\n";

fn td_judge(s: &TdScenario, op: &Operation, tr: &TdTruth, ownership: &str) -> String {
    let mut problems = Vec::new();
    let succeeded = op.state == OperationState::Succeeded;
    if succeeded && !ownership.starts_with("confirmed ") && s.name != "retire" {
        problems.push(format!(
            "succeeded and the ownership View shows {ownership}"
        ));
    }
    if !tr.stuck.is_empty() && succeeded {
        problems.push("succeeded with unfinished records".to_owned());
    }
    match s.name {
        "checkpoint" => {
            if tr.new_captures.len() > 1 || (succeeded && tr.new_captures.len() != 1) {
                problems.push(format!("{} captures", tr.new_captures.len()));
            }
        }
        "revert" => {
            if tr.new_restores.len() > 1 || (succeeded && tr.new_restores.len() != 1) {
                problems.push(format!("{} restores", tr.new_restores.len()));
            }
            if !tr.new_captures.is_empty() {
                problems.push("a revert made a capture".to_owned());
            }
        }
        "retire" => {
            if tr.retired.len() > 1 || (tr.retired.len() == 1 && tr.retired[0].is_empty()) {
                problems.push(format!("retired {:?}", tr.retired));
            }
            if succeeded && tr.retired.len() != 1 {
                problems.push("succeeded and nothing was retired".to_owned());
            }
        }
        "fork" => {
            if tr.new_clones.len() > 1 {
                problems.push(format!("{} clones for one copy", tr.new_clones.len()));
            }
            if succeeded
                && (tr.new_clones.len() != 1
                    || tr.new_captures.len() != 1
                    || !tr.retired.is_empty())
            {
                problems
                    .push("succeeded without one clone from its own checkpoint, kept".to_owned());
            }
        }
        _ => {}
    }
    if problems.is_empty() {
        "pass".to_owned()
    } else {
        format!("FAIL: {}", problems.join("; "))
    }
}

struct TdDriver {
    fc: FcDriver,
    copies: Vec<String>,
    kept: String,
}

impl TdDriver {
    fn run_long(&mut self, key: &str, capability: &str, arguments: &Value) -> Operation {
        let id = self.fc.must_send(key, capability, arguments);
        self.fc.settle_within(&id, Duration::from_secs(30 * 60))
    }

    fn seal(&mut self, key: &str) -> String {
        self.fc.bring("stopped", &format!("{key}-stop"));
        let args = self.fc.argument();
        let op = self.run_long(key, MACHINE_CHECKPOINT_V1, &args);
        if op.state != OperationState::Succeeded {
            let state = op.state.to_string();
            self.fc.setup_failed(
                key,
                MACHINE_CHECKPOINT_V1,
                &state,
                "",
                &format!("the setup's checkpoint ended {state}"),
            );
        }
        op.id.as_str().to_owned()
    }

    fn reusable(&mut self) -> Option<String> {
        let kept = std::mem::take(&mut self.kept);
        if kept.is_empty() {
            return None;
        }
        let request = start_request_id(&kept);
        let captures: Vec<TdCapture> = self
            .fc
            .runtime
            .get_json("/v1/captures")
            .expect("GET /v1/captures");
        for c in captures {
            if c.machine_id == self.fc.id && c.request_id == request {
                if c.stage == "ready" && c.retire_request_id.is_empty() {
                    return Some(kept);
                }
                self.fc.gate.logf(format!(
                    "the last row's newer seal {kept} is {} with retire request {:?}: this row seals twice",
                    c.stage, c.retire_request_id
                ));
                return None;
            }
        }
        self.fc.gate.logf(format!(
            "the runtime lists no capture of the last row's newer seal {kept}: this row seals twice"
        ));
        None
    }

    fn arguments(&mut self, s: &TdScenario, n: usize) -> Value {
        let key = format!("setup-{}-{n}", s.name);
        match s.name {
            "checkpoint" => {
                self.fc.bring("stopped", &key);
                self.fc.argument()
            }
            "revert" => {
                self.seal(&key);
                self.fc.argument()
            }
            "retire" => {
                let older = self
                    .reusable()
                    .unwrap_or_else(|| self.seal(&format!("{key}-older")));
                self.kept = self.seal(&format!("{key}-newer"));
                json!({"checkpoint": older})
            }
            _ => {
                self.fc.bring("stopped", &key);
                let copied = format!("{}-copy-{n}", self.fc.machine);
                ours(&copied);
                self.copies.push(copied.clone());
                let mut args = self.fc.argument();
                args["copies"] = json!([copied]);
                args
            }
        }
    }

    fn drop_copies(&mut self) {
        let copies = std::mem::take(&mut self.copies);
        for copied in copies {
            destroy_copy(&self.fc.gate, &self.fc.runtime, &copied);
        }
    }

    fn record_row(
        &mut self,
        s: &TdScenario,
        death: &str,
        op: &Operation,
        before: &TdState,
        from: Duration,
    ) {
        let now = read_track_d_state(&self.fc.runtime);
        let mut tr = truth_for(&self.fc.id, &self.fc.machine, before, &now);
        let obs = self.fc.observed().unwrap_or_default();
        tr.state.clone_from(&obs.state);
        let timing = self.fc.timing(from);
        let mut ownership = self.fc.ownership();
        let mut row = KillRow {
            scenario: s.name.to_owned(),
            capability: s.capability.to_owned(),
            death: death.to_owned(),
            journal: self.fc.journal_of(op),
            outcome: op.state.to_string(),
            ownership: ownership.clone(),
            engine: tr.to_string(),
            verdict: td_judge(s, op, &tr, &ownership),
            ..KillRow::default()
        };
        timed(&mut row, timing);
        append_retried_to_engine(&mut row.engine, &self.fc.runtime.reads.take());
        if row.verdict != "pass" {
            self.fc.gate.errorf(format!(
                "{} {death}: {} (Forge {}, runtime {tr})",
                s.name, row.verdict, op.state
            ));
        }
        if ownership.starts_with("unknown ") {
            ownership.push_str("; ");
            ownership.push_str(&self.fc.resolve());
            row.ownership.clone_from(&ownership);
        }
        self.fc.rows.push(row);
        self.fc.kept.keep(&obs, &ownership, self.fc.sent.len());
        self.drop_copies();
    }

    fn once(&mut self, s: &TdScenario, n: usize, death: &str, die: Value) -> bool {
        let arguments = self.arguments(s, n);
        let key = format!("kill-{}-{n}", s.name);
        let before = read_track_d_state(&self.fc.runtime);
        let logged = self.fc.log_size();
        self.fc.restart(&json!({"die": die}));
        let _ = self.fc.send(&key, s.capability, &arguments);
        let wait_res = self.fc.h.wait(Duration::from_secs(30 * 60));
        let died = monotonic_elapsed();
        let Ok(code) = wait_res else {
            let id = self.fc.must_send(&key, s.capability, &arguments);
            let op = self.fc.settle_within(&id, Duration::from_secs(30 * 60));
            if op.state != OperationState::Succeeded {
                self.fc.gate.errorf(format!(
                    "{} {death}: the undisturbed run ended {}: {}",
                    s.name,
                    op.state,
                    self.fc.why(&op)
                ));
            }
            self.drop_copies();
            return false;
        };
        let why = self.fc.died(logged);
        if !why.contains("harness.die") || code != -1 {
            self.fc.gate.errorf(format!(
                "{} {death}: the daemon exited {code} without the harness's death: {why}",
                s.name
            ));
        }
        self.fc.restart(&json!({}));
        let id = self.fc.must_send(&key, s.capability, &arguments);
        let op = self.fc.settle_within(&id, Duration::from_secs(30 * 60));
        self.record_row(s, death, &op, &before, died);
        true
    }

    fn lost_row(&mut self, s: &TdScenario, n: usize) {
        let arguments = self.arguments(s, n);
        let before = read_track_d_state(&self.fc.runtime);
        self.fc
            .restart(&json!({"lose": {"method": s.method, "path": s.path}}));
        let sent = monotonic_elapsed();
        let key = format!("lost-{}-{n}", s.name);
        let op = self.run_long(&key, s.capability, &arguments);
        let death = format!("none: the answer to {} {} lost", s.method, s.path);
        self.record_row(s, &death, &op, &before, sent);
        self.fc.restart(&json!({}));
    }

    fn dry_run(&mut self, s: &TdScenario) -> usize {
        let arguments = self.arguments(s, 0);
        let before = read_track_d_state(&self.fc.runtime);
        let _ = std::fs::remove_file(boundaries_path(&self.fc.h));
        self.fc.restart(&json!({"record_boundaries": true}));
        let sent = monotonic_elapsed();
        let key = format!("dry-{}", s.name);
        let op = self.run_long(&key, s.capability, &arguments);
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "the dry run of {} ended {}: {}; {}",
            s.name,
            op.state,
            self.fc.entries_of(op.id.as_str()),
            self.fc.why(&op)
        );
        let count = recorded_boundaries(&self.fc.h)
            .into_iter()
            .filter(|b| b.capability == s.capability)
            .count();
        self.fc.restart(&json!({}));
        self.record_row(s, "none: the dry run", &op, &before, sent);
        count
    }
}

#[test]
fn test_track_d_on_the_firecracker_kind_survives_a_real_kill_at_every_boundary() {
    if !firecracker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_FIRECRACKER_LIVE=1 runs track D's kill rows against this host's Firecracker runtime"
        );
        return;
    }
    let gate = TestGate::new(
        "test_track_d_on_the_firecracker_kind_survives_a_real_kill_at_every_boundary",
    );
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_track_d_on_the_firecracker_kind_survives_a_real_kill_at_every_boundary",
    );
    let _gate_lock = lock_firecracker_gate();
    let r = FcRuntime::new(O6_SOCKET);
    require_track_d(&r);

    let gitlab_token = random_token("glpat-fc-");
    GitLabStandIn::with_server(gitlab_token.clone(), |server| {
        let access = format!(
            "roots: ca.pem\ndestinations:\n  - {{name: gitlab, base: {url}/gitlab, account: SOMEWHERE_D2_GITLAB, credential: {{basic: {{user: oauth2}}}}, methods: [GET], paths: [/]}}\n",
            url = server.url
        );
        let forge = installed_forge();
        let mut base_files = BTreeMap::new();
        base_files.insert(
            ".config/somewhere/ca.pem".to_owned(),
            String::from_utf8_lossy(&server.ca).into_owned(),
        );
        base_files.insert(".config/somewhere/access.yaml".to_owned(), access);
        base_files.insert(WORLD_FILE.to_owned(), "{}".to_owned());

        let every = std::env::var("SOMEWHERE_FIRECRACKER_TRACKD_FORK_EVERY").as_deref() == Ok("1");
        let all = td_scenarios();
        with_plan_firecracker_run(
            &r,
            fc_trackd_gate(),
            &all,
            |s| s.name,
            td_machine_for,
            |name| {
                if name == "fork" && every {
                    TD_FORK_EVERY.to_owned()
                } else {
                    String::new()
                }
            },
            |plan| {
                let mut results = vec![KillResult::default(); plan.scenarios.len()];

                plan.each(&mut results, |p| {
                    let s = p.scenario;
                    let sub_gate = TestGate::child(format!("fc-trackd-{}", s.name));
                    let _drain_sub = DrainOnDrop::new(&sub_gate);
                    let sub_stop = stop.for_test(sub_gate.clone() as Arc<dyn GateT>);
                    let mut result = KillResult {
                        started: true,
                        ..KillResult::default()
                    };
                    let machine = td_machine_for(s.name);
                    let rm_gate = Arc::downgrade(&sub_gate);
                    let rm_r = r.clone();
                    let rm_machine = machine.clone();
                    sub_stop.own(format!("{machine} on the Firecracker runtime"), move || {
                        match rm_gate.upgrade() {
                            Some(g) => remove_machine(&g, &rm_r, &rm_machine),
                            None => false,
                        }
                    });
                    let opts = Options {
                        config: td_config(&forge),
                        forge: forge.clone(),
                        files: base_files.clone(),
                        env: vec![("SOMEWHERE_D2_GITLAB".to_owned(), gitlab_token.clone())],
                        ..Options::default()
                    };
                    let (fc, _m_lock) = start_firecracker_scenario(
                        Arc::clone(&sub_gate),
                        sub_stop.clone(),
                        &r,
                        &plan,
                        p,
                        &machine,
                        opts,
                    );
                    let mut d = TdDriver {
                        fc,
                        copies: Vec::new(),
                        kept: String::new(),
                    };

                    let total = d.dry_run(&s);
                    sub_gate.logf(format!("{}: {total} boundaries", s.name));
                    if s.every || every {
                        for n in 1..=total {
                            sub_stop.check();
                            if !d.once(
                                &s,
                                n,
                                &format!("boundary {n} of {total}"),
                                json!({"at": "boundary", "capabilities": [s.capability], "nth": n}),
                            ) {
                                sub_gate.errorf(format!(
                                    "{}: boundary {n} of the dry run's {total} was never reached",
                                    s.name
                                ));
                                break;
                            }
                        }
                    }
                    if !d.once(
                        &s,
                        total + 1,
                        &format!("after the answer of {}, before the receipt", s.answered),
                        json!({"at": "answer", "capability": s.answered}),
                    ) {
                        sub_gate.errorf(format!(
                            "{}: the provider never answered {}",
                            s.name, s.answered
                        ));
                    }
                    let what = format!("{} {}", s.method, s.path);
                    if !d.once(
                        &s,
                        total + 2,
                        &format!("after the runtime answered {what}"),
                        json!({"at": "engine_answer", "method": s.method, "path": s.path}),
                    ) {
                        sub_gate.errorf(format!("{}: the runtime never answered {what}", s.name));
                    }
                    d.lost_row(&s, total + 3);
                    d.drop_copies();
                    d.fc.finish_scenario(&mut result);

                    let passed_before_cleanup =
                        result.complete && all_passed(!sub_gate.errors().is_empty(), &result.rows);
                    if !passed_before_cleanup {
                        d.fc.h.keep();
                    }
                    drop(d);
                    sub_gate.drain_cleanups();
                    if result.complete
                        && all_passed(!sub_gate.errors().is_empty(), &result.rows)
                        && let Err(err) = plan.keep_pass(p, false, &result.rows, &result.notes)
                    {
                        sub_gate.errorf(format!("keep pass {}: {err}", p.name));
                    }
                    let sub_errors = sub_gate.errors();
                    for err in sub_errors {
                        gate.errorf(err);
                    }
                    result
                });

                if let Err(err) = plan.record(&results, Some(&stop)) {
                    gate.errorf(format!("write record: {err}"));
                }
            },
        );
    });
    gate.finish();
}

#[test]
fn test_brokered_access_on_a_firecracker_guest() {
    if !firecracker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_FIRECRACKER_LIVE=1 runs brokered access against this host's Firecracker runtime"
        );
        return;
    }
    let gate = TestGate::new("test_brokered_access_on_a_firecracker_guest");
    let _drain_gate = DrainOnDrop::new(&gate);
    let (stop, _stop_guard) = start_live_stop(
        Arc::clone(&gate),
        "test_brokered_access_on_a_firecracker_guest",
    );
    let _gate_lock = lock_firecracker_gate();
    let _m_lock = lock_firecracker_machine(TD_BROKER);
    let r = FcRuntime::new(O6_SOCKET);
    require_track_d(&r);
    make_machine(&gate, &r, TD_BROKER);
    let copied = format!("{TD_BROKER}-copied");
    let rm_gate = Arc::downgrade(&gate);
    let rm_r = r.clone();
    let rm_copied = copied.clone();
    stop.own(
        format!("{TD_BROKER} and its copied on the Firecracker runtime"),
        move || match rm_gate.upgrade() {
            Some(g) => {
                destroy_copy(&g, &rm_r, &rm_copied);
                remove_machine(&g, &rm_r, TD_BROKER)
            }
            None => false,
        },
    );

    let rows_slot = Arc::new(Mutex::new(Vec::<String>::new()));
    let finished_slot = Arc::new(AtomicBool::new(false));
    let rows_c = Arc::clone(&rows_slot);
    let fin_c = Arc::clone(&finished_slot);
    let rec_gate = Arc::downgrade(&gate);
    let rec_stop = stop.clone();
    gate.cleanup(Box::new(move || {
        let rows = rows_c
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let done = fin_c.load(Ordering::Acquire);
        let mut table = format!(
            "| Row | What happened | Verdict |\n| --- | --- | --- |\n{}\n",
            rows.join("\n")
        );
        let ended = unfinished(Some(&rec_stop), done);
        if !ended.is_empty() {
            table.push_str(&format!(
                "\nNot run: the gate {ended} after the rows above.\n"
            ));
        }
        if let Some(g) = rec_gate.upgrade() {
            g.logf(format!("brokered access on a Firecracker guest:\n{table}"));
        }
        if let Ok(path) = std::env::var("SOMEWHERE_FIRECRACKER_BROKER_RECORD")
            && !path.is_empty()
            && let Err(err) = write_record_file(Path::new(&path), table.as_bytes())
            && let Some(g) = rec_gate.upgrade()
        {
            g.errorf(format!("write the record: {err}"));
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

    let gitlab_token = random_token("glpat-fc-");
    GitLabStandIn::with_server(gitlab_token.clone(), |server| {
        let access = format!(
            "roots: ca.pem\ndestinations:\n  - {{name: gitlab, base: {url}/gitlab, account: SOMEWHERE_D2_GITLAB, credential: {{basic: {{user: oauth2}}}}, methods: [GET, POST], paths: [/]}}\n",
            url = server.url
        );
        let forge = installed_forge();
        let mut files = BTreeMap::new();
        files.insert(
            ".config/somewhere/ca.pem".to_owned(),
            String::from_utf8_lossy(&server.ca).into_owned(),
        );
        files.insert(".config/somewhere/access.yaml".to_owned(), access);
        files.insert(WORLD_FILE.to_owned(), "{}".to_owned());

        let h = Harness::start(
            "fc-broker",
            Options {
                config: td_config(&forge),
                forge,
                approvals: Some(BROKER_APPROVALS.to_owned()),
                files,
                env: vec![("SOMEWHERE_D2_GITLAB".to_owned(), gitlab_token.clone())],
                ..Options::default()
            },
        );
        let made = observed_by_name(&r, TD_BROKER)
            .unwrap_or_else(|| panic!("the runtime lists no {TD_BROKER}"));
        let mut d = TdDriver {
            fc: FcDriver {
                gate: Arc::clone(&gate),
                h,
                runtime: r.clone(),
                machine: TD_BROKER.to_owned(),
                id: made.machine.id,
                schemas: BTreeMap::new(),
                rows: Vec::new(),
                sent: Vec::new(),
                others: String::new(),
                stop,
                before: BTreeMap::new(),
                kept: sw_gates::live::firecracker_reads::KeptObservation::new(),
            },
            copies: Vec::new(),
            kept: String::new(),
        };
        d.fc.adopt();
        d.fc.bring("stopped", "broker-stop");
        let mut args = d.fc.argument();
        args["copies"] = json!([copied]);
        let op = d.run_long("broker-fork", MACHINE_FORK_V1, &args);
        row(
            "a fork of a managed guest on a Firecracker instance that brokers access",
            &op.state.to_string(),
            op.state == OperationState::Succeeded,
        );
        assert_eq!(
            op.state,
            OperationState::Succeeded,
            "the fork ended {}: {}; {}",
            op.state,
            d.fc.entries_of(op.id.as_str()),
            d.fc.why(&op)
        );

        let obs = observed_by_name(&r, &copied)
            .unwrap_or_else(|| panic!("the runtime lists no {copied}"));
        #[derive(Deserialize)]
        struct ObsList {
            #[serde(default)]
            machines: Vec<ObsItem>,
        }
        #[derive(Deserialize)]
        struct ObsItem {
            machine: ObsMachine,
            #[serde(default)]
            broker_channel: String,
        }
        #[derive(Deserialize)]
        struct ObsMachine {
            id: String,
        }
        let full: ObsList = r
            .get_json("/v1/observations")
            .expect("GET /v1/observations");
        let channel = full
            .machines
            .into_iter()
            .find(|m| m.machine.id == obs.machine.id)
            .map(|m| m.broker_channel)
            .unwrap_or_default();
        row(
            "the runtime binds the copied to the channel forged made",
            &channel,
            !channel.is_empty(),
        );

        let intents = tempfile::tempdir().expect("intents tempdir");
        let fc_target = format!("firecracker/{copied}");
        let granted = run_cli(
            &d.fc.h,
            intents.path(),
            &[
                "access",
                "grant",
                &fc_target,
                "gitlab",
                "--key",
                "grant-fc-gitlab",
            ],
        );
        row(
            "grant gitlab with forge access grant",
            granted.stdout.trim(),
            granted.success(),
        );
        let guestd_path =
            require_binary("SOMEWHERE_GUESTD_STATIC").expect("SOMEWHERE_GUESTD_STATIC");
        let guestd_bytes = std::fs::read(&guestd_path).expect("read SOMEWHERE_GUESTD_STATIC");
        let start_fwd_ok = run_machined_exec_bytes(
            &obs.machine.id,
            &guestd_bytes,
            &[
                "sh",
                "-c",
                "cat > /tmp/sw-guestd && chmod 700 /tmp/sw-guestd && (setsid /tmp/sw-guestd --forward-broker vsock:7700 >/dev/null 2>&1 &)",
            ],
        );
        assert!(
            start_fwd_ok.1,
            "the forwarder did not start in the guest: {}",
            start_fwd_ok.0
        );
        await_listening(FORWARDER_LISTEN, || {
            guest_run(&r, &copied, "", &["cat", "/proc/net/tcp"]).0
        });
        let (out, ok) = guest_run(
            &r,
            &copied,
            "",
            &["curl", "-sS", "http://127.0.0.1:7700/gitlab/api/v4/user"],
        );
        row(
            "a request from the guest reaches GitLab through vsock and the broker",
            out.trim(),
            ok && out.contains("gate"),
        );
        let find_script = format!(
            "grep -rIl -e {gitlab_token} /home /etc /tmp 2>/dev/null; env | grep -c {gitlab_token}; true"
        );
        let (found, _) = guest_run(&r, &copied, "", &["sh", "-c", &find_script]);
        row(
            "no token on the guest's disk or in its environment",
            found.trim(),
            !found.contains('/'),
        );
        let revoked = run_cli(
            &d.fc.h,
            intents.path(),
            &[
                "access",
                "revoke",
                &fc_target,
                "gitlab",
                "--key",
                "revoke-fc-gitlab",
            ],
        );
        row(
            "revoke with forge access revoke",
            revoked.stdout.trim(),
            revoked.success(),
        );
        let before = server.count("gitlab");
        let (code_out, _) = guest_run(
            &r,
            &copied,
            "",
            &[
                "curl",
                "-sS",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "http://127.0.0.1:7700/gitlab/api/v4/user",
            ],
        );
        let code = code_out.trim();
        row(
            "the next request after the revoke is refused and never reaches GitLab",
            code,
            code != "200" && !code.is_empty() && server.count("gitlab") == before,
        );
        let _ = (ACCESS_GRANT_V1, ACCESS_REVOKE_V1);
        finished_slot.store(true, Ordering::Release);
    });
    gate.finish();
}

fn run_machined_exec_bytes(machine_id: &str, stdin: &[u8], argv: &[&str]) -> (String, bool) {
    let bin = crate::runtime::installed_machined();
    let mut args = vec![
        "host",
        "runtime",
        "exec",
        "--runtime-socket",
        O6_SOCKET,
        "--",
        machine_id,
    ];
    args.extend_from_slice(argv);
    let spec = sw_tools_core::process::CommandSpec::new(bin)
        .args(args)
        .stdin(stdin.to_vec())
        .timeout(Duration::from_secs(600));
    match sw_tools_core::process::run_captured_outcome(&spec, None) {
        Ok(outcome) => {
            let mut out = String::from_utf8_lossy(&outcome.output.stdout).into_owned();
            out.push_str(&String::from_utf8_lossy(&outcome.output.stderr));
            (out, outcome.output.success)
        }
        Err(e) => (e.to_string(), false),
    }
}
