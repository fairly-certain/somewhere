//! Live Docker brokered access gate (`docker_broker_test.go`).

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_contract::OperationState;
use sw_gates::cli::run_cli;
use sw_gates::harness::{Harness, Options};
use sw_gates::live::docker_plan::WORLD_FILE;
use sw_gates::live::stop::{GateT, unfinished};
use sw_gates::live::timings::format_go_duration;
use sw_gates::scorecard::quantile;
use sw_names::{
    ACCESS_GRANT_V1, ACCESS_REVOKE_V1, MACHINE_CREATE_V1, MACHINE_DELETE_V1, MACHINE_FORK_V1,
    MACHINE_START_V1, MACHINE_STOP_V1,
};
use sw_tools_core::time::monotonic_elapsed;

use crate::broker_common::{
    BASIC_API_USER, BROKER_APPROVALS, BROKER_CEILING, BROKER_INSTANCE, BROKER_PREFIX,
    BROKER_SOCKET, BrokerSocketClient, BrokerTokens, DirectHttpsClient, FORWARDER_LISTEN, StandIn,
    await_listening, broker_socket_request, channel_of, exec_shell, guest_image, holds,
    random_token, sweep_broker,
};
use crate::common::{
    TestGate, docker_live_enabled, lock_docker_live, machine_arg, seal_of, start_live_stop,
    write_record_file,
};
use crate::driver::KillDriver;
use crate::engine::{Engine, docker_cli};

const REVOCATIONS: usize = 100;
const OVERHEAD_REQUESTS: usize = 200;

fn guest(machine: &str, script: &str) -> (String, bool) {
    exec_shell(BROKER_PREFIX, machine, script)
}

#[test]
fn test_brokered_access_on_the_live_engine() {
    if !docker_live_enabled() {
        eprintln!(
            "skip: SOMEWHERE_DOCKER_LIVE=1 runs brokered access against this host's Docker engine"
        );
        return;
    }
    let gate = TestGate::new("test_brokered_access_on_the_live_engine");
    let (stop, _stop_guard) =
        start_live_stop(Arc::clone(&gate), "test_brokered_access_on_the_live_engine");
    let _lock = lock_docker_live();
    let e = Engine::new();
    sweep_broker(&e);
    let e_clean = e.clone();
    stop.own(
        format!("every container, image and volume labelled {BROKER_INSTANCE}"),
        move || {
            sweep_broker(&e_clean);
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
        rec_gate.logf(format!("brokered access on the live engine:\n{table}"));
        if let Ok(path) = std::env::var("SOMEWHERE_DOCKER_BROKER_RECORD")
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
        gitlab: random_token("glpat-d2-"),
        basic_api: random_token("basicAPI-d2-"),
        proget: random_token("proget-d2-"),
        model: random_token("sk-d2-"),
    };
    StandIn::with_server(tokens.clone(), |server| {
        let image = guest_image();
        let config = format!(
            "fleet:\n  local_name: gate\ninstances:\n  - id: {BROKER_INSTANCE}\n    kind: docker\n    configuration:\n      image: {image}\n      prefix: {BROKER_PREFIX}\n      command: [\"sh\", \"-c\", \"trap 'exit 0' TERM; while true; do sleep 1; done\"]\n      stop_grace_seconds: 2\n"
        );
        let access = format!(
            "roots: ca.pem\ndestinations:\n  - {{name: gitlab, base: {url}/gitlab, account: SOMEWHERE_D2_GITLAB, credential: {{basic: {{user: oauth2}}}}, methods: [GET, POST], paths: [/]}}\n  - {{name: basic-api, base: {url}/basic-api, account: SOMEWHERE_D2_BASIC_API, credential: {{basic: {{user: {BASIC_API_USER}}}}}, methods: [GET], paths: [/rest/api/]}}\n  - {{name: proget, base: {url}/proget, account: SOMEWHERE_D2_PROGET, credential: {{header: X-ApiKey}}, methods: [GET], paths: [/]}}\n  - {{name: model, base: {url}/model, account: SOMEWHERE_D2_MODEL, credential: {{header: x-api-key}}, methods: [POST], paths: [/v1/]}}\n",
            url = server.url
        );
        let mut files = BTreeMap::new();
        files.insert(
            ".config/somewhere/ca.pem".to_owned(),
            String::from_utf8_lossy(&server.ca).into_owned(),
        );
        files.insert(
            ".config/somewhere/ceilings/own-gitlab.yaml".to_owned(),
            BROKER_CEILING.to_owned(),
        );
        files.insert(".config/somewhere/access.yaml".to_owned(), access);
        files.insert(WORLD_FILE.to_owned(), "{}".to_owned());

        let h = Harness::start(
            "docker-broker",
            Options {
                config,
                docker_bundle: true,
                approvals: Some(BROKER_APPROVALS.to_owned()),
                files,
                env: vec![
                    ("SOMEWHERE_D2_GITLAB".to_owned(), tokens.gitlab.clone()),
                    (
                        "SOMEWHERE_D2_BASIC_API".to_owned(),
                        tokens.basic_api.clone(),
                    ),
                    ("SOMEWHERE_D2_PROGET".to_owned(), tokens.proget.clone()),
                    ("SOMEWHERE_D2_MODEL".to_owned(), tokens.model.clone()),
                ],
                ..Options::default()
            },
        );
        let mut d = KillDriver::new(Arc::clone(&gate), h, e, Some(stop));
        let intents = tempfile::tempdir().expect("intents tempdir");

        // Row 1: clone from GitLab and call model, Basic API, and ProGet with no token in the guest.
        d.made("src");
        let start_op = d.run("start-src", MACHINE_START_V1, &machine_arg("src"));
        assert_eq!(start_op.state, OperationState::Succeeded, "start src");
        let channel = channel_of(&d.h, BROKER_INSTANCE, "src");
        for destination in ["gitlab", "model", "basic-api", "proget"] {
            let key = format!("grant-src-{destination}");
            let r = run_cli(
                &d.h,
                intents.path(),
                &["access", "grant", "docker/src", destination, "--key", &key],
            );
            row(
                &format!("grant {destination} with forge access grant"),
                r.stdout.trim(),
                r.success(),
            );
        }
        let (_, fwd_ok) = guest(
            "src",
            &format!("sw-guestd --forward-broker {BROKER_SOCKET} >/dev/null 2>&1 &"),
        );
        assert!(fwd_ok, "the forwarder did not start in the guest");
        await_listening(FORWARDER_LISTEN, || guest("src", "cat /proc/net/tcp").0);
        let (out, ok) = guest(
            "src",
            "git clone -q http://127.0.0.1:7700/gitlab/group/repo.git /root/repo && cat /root/repo/README",
        );
        row(
            "git clone through the broker",
            out.trim(),
            ok && out.contains("brokered"),
        );
        let (out, ok) = guest(
            "src",
            r#"wget -qO- --header 'Content-Type: application/json' --post-data '{"prompt": "hi"}' http://127.0.0.1:7700/model/v1/messages"#,
        );
        row(
            "the model provider through the broker",
            out.trim(),
            ok && out.contains("brokered"),
        );
        let (out, ok) = guest(
            "src",
            "wget -qO- http://127.0.0.1:7700/basic-api/rest/api/2/myself && wget -qO- http://127.0.0.1:7700/proget/nuget/feed/",
        );
        row(
            "Basic API and ProGet through the broker",
            out.trim(),
            ok && out.contains("basic-api") && out.contains("proget"),
        );
        let src_container = format!("{BROKER_PREFIX}src");
        let exported = docker_cli(&["export", &src_container]);
        let inspected = docker_cli(&["inspect", &src_container]);
        let (env_out, _) = guest("src", "env; cat /proc/1/environ");
        let mut haystack = Vec::with_capacity(exported.len() + inspected.len() + env_out.len());
        haystack.extend_from_slice(&exported);
        haystack.extend_from_slice(&inspected);
        haystack.extend_from_slice(env_out.as_bytes());
        let found = holds(&haystack, &tokens.all());
        row(
            "no token in the machine's filesystem, configuration or environment",
            &format!(
                "{} bytes of filesystem searched; tokens found: {found:?}",
                exported.len()
            ),
            found.is_empty(),
        );

        // Row 2: a request carrying its own credential is refused and never reaches GitLab.
        let (guest_out, _) = guest(
            "src",
            "wget -qO- --header 'PRIVATE-TOKEN: guest-own-token' http://127.0.0.1:7700/gitlab/api/v4/user 2>&1; true",
        );
        let (code, body) = broker_socket_request(
            &channel,
            "GET",
            "/gitlab/api/v4/user",
            &[("PRIVATE-TOKEN", "guest-own-token")],
            None,
        );
        row(
            "a request with its own credential is refused",
            &format!("guest: {}; host: {code} {body}", guest_out.trim()),
            code == 403
                && body.contains("SW_ACCESS_CREDENTIAL_SENT")
                && !server.saw("guest-own-token"),
        );

        // Row 3: revocation takes effect on the next request across at least 100 revocations.
        let mut latencies = Vec::with_capacity(REVOCATIONS);
        let mut refused_next = 0usize;
        for i in 0..REVOCATIONS {
            let g = d.run(
                &format!("grant-proget-{i}"),
                ACCESS_GRANT_V1,
                &json!({"machine": "docker/src", "destination": "proget"}),
            );
            assert_eq!(g.state, OperationState::Succeeded, "grant {i}: {}", g.state);
            let (c, b) = broker_socket_request(&channel, "GET", "/proget/feed", &[], Some(b"{}"));
            assert_eq!(c, 200, "granted request {i}: {c} {b}");
            let rev = d.run(
                &format!("revoke-proget-{i}"),
                ACCESS_REVOKE_V1,
                &json!({"machine": "docker/src", "destination": "proget"}),
            );
            let at = monotonic_elapsed();
            assert_eq!(
                rev.state,
                OperationState::Succeeded,
                "revoke {i}: {}",
                rev.state
            );
            let (c, b) = broker_socket_request(&channel, "GET", "/proget/feed", &[], Some(b"{}"));
            latencies.push(monotonic_elapsed().saturating_sub(at));
            if c == 403 && b.contains("SW_ACCESS_NOT_GRANTED") {
                refused_next += 1;
            }
        }
        let (after_out, _) = guest(
            "src",
            "wget -qO- http://127.0.0.1:7700/proget/feed 2>&1; true",
        );
        row(
            "revoking the grant fails the next request",
            &format!(
                "{refused_next} of {REVOCATIONS} revocations refused the next request; from the guest after the last: {}",
                after_out.trim()
            ),
            refused_next == REVOCATIONS,
        );
        measures_slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(format!(
            "Revocation, from the revoke's settled result read by the client to the first refused request, over {REVOCATIONS} revocations: p50 {}, p95 {}, max {}.",
            format_go_duration(quantile(&latencies, 0.5)),
            format_go_duration(quantile(&latencies, 0.95)),
            format_go_duration(quantile(&latencies, 1.0)),
        ));

        // Row 4: broker overhead vs direct TLS call.
        let g = d.run(
            "grant-proget-overhead",
            ACCESS_GRANT_V1,
            &json!({"machine": "docker/src", "destination": "proget"}),
        );
        assert_eq!(g.state, OperationState::Succeeded, "grant for overhead");
        let mut direct = DirectHttpsClient::connect(&server.url, &server.ca);
        let mut broker_client = BrokerSocketClient::connect(&channel);
        let mut brokered = Vec::with_capacity(OVERHEAD_REQUESTS);
        let mut straight = Vec::with_capacity(OVERHEAD_REQUESTS);
        for _ in 0..OVERHEAD_REQUESTS {
            let start = monotonic_elapsed();
            let (c, b) = broker_client.request("GET", "/proget/feed", &[], Some(b"{}"));
            assert_eq!(c, 200, "brokered: {c} {b}");
            brokered.push(monotonic_elapsed().saturating_sub(start));

            let start = monotonic_elapsed();
            let sc = direct.get("/proget/feed", "X-ApiKey", &tokens.proget);
            assert_eq!(sc, 200, "direct: {sc}");
            straight.push(monotonic_elapsed().saturating_sub(start));
        }
        let b50 = quantile(&brokered, 0.5);
        let b95 = quantile(&brokered, 0.95);
        let s50 = quantile(&straight, 0.5);
        let s95 = quantile(&straight, 0.95);
        measures_slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(format!(
            "A request through the broker, {OVERHEAD_REQUESTS} each way with connections kept: p50 {} and p95 {}, against p50 {} and p95 {} direct; the broker adds {} at p50 and {} at p95.",
            format_go_duration(b50),
            format_go_duration(b95),
            format_go_duration(s50),
            format_go_duration(s95),
            format_go_duration(b50.saturating_sub(s50)),
            format_go_duration(b95.saturating_sub(s95)),
        ));

        // Row 5: fork copy has its own socket and no grant; recreated machine holds no prior grant.
        let stop_src = d.run("stop-src", MACHINE_STOP_V1, &machine_arg("src"));
        assert_eq!(stop_src.state, OperationState::Succeeded, "stop src");
        let seal_op = d.sealed_checkpoint("checkpoint-src", "src");
        let capture_image = seal_of(&d.h, &seal_op)
            .get("capture")
            .and_then(|c| c.get("capture"))
            .and_then(|c| c.get("image"))
            .and_then(serde_json::Value::as_str)
            .expect("capture image")
            .to_owned();
        let fork_op = d.run(
            "fork-src",
            MACHINE_FORK_V1,
            &json!({"machine": "docker/src", "copies": ["cp1"], "checkpoint": seal_op}),
        );
        assert_eq!(fork_op.state, OperationState::Succeeded, "fork");
        let copy_channel = channel_of(&d.h, BROKER_INSTANCE, "cp1");
        let (mounts, _) = guest(
            "cp1",
            "ls -A /run/forge; grep ' /run/forge ' /proc/self/mounts",
        );
        let (copy_status, copy_body) = broker_socket_request(
            &copy_channel,
            "GET",
            "/gitlab/api/v4/user",
            &[],
            Some(b"{}"),
        );
        let base_name = |p: &str| {
            Path::new(p)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_owned()
        };
        row(
            "a fork's copy has its own socket and no grant",
            &format!(
                "its channel {}, not the source's {}; in the copy: {}; a request: {copy_status} {copy_body}",
                base_name(&copy_channel),
                base_name(&channel),
                mounts.split_whitespace().collect::<Vec<_>>().join(" "),
            ),
            copy_channel != channel
                && copy_status == 403
                && copy_body.contains("SW_ACCESS_NOT_GRANTED"),
        );

        let del = d.run(
            "delete-src",
            MACHINE_DELETE_V1,
            &json!({"machine": "docker/src", "force": true}),
        );
        assert_eq!(del.state, OperationState::Succeeded, "delete src");
        let again_create = d.run(
            "create-src-again",
            MACHINE_CREATE_V1,
            &json!({"machine": "docker/src", "from": capture_image}),
        );
        assert_eq!(
            again_create.state,
            OperationState::Succeeded,
            "create src again"
        );
        let again_start = d.run("start-src-again", MACHINE_START_V1, &machine_arg("src"));
        assert_eq!(
            again_start.state,
            OperationState::Succeeded,
            "start src again"
        );
        let again_channel = channel_of(&d.h, BROKER_INSTANCE, "src");
        let (again_status, again_body) = broker_socket_request(
            &again_channel,
            "GET",
            "/gitlab/api/v4/user",
            &[],
            Some(b"{}"),
        );
        row(
            "the machine made again from its capture holds no grant of the one before it",
            &format!(
                "its channel {}, the first's {}; a request under the first's grant: {again_status} {again_body}",
                base_name(&again_channel),
                base_name(&channel),
            ),
            again_channel != channel
                && again_status == 403
                && again_body.contains("SW_ACCESS_EPOCH"),
        );

        // Row 6: the capture image holds no credential.
        let saved = docker_cli(&["image", "save", &capture_image]);
        let found = holds(&saved, &tokens.all());
        row(
            "a reusable base built from a machine with grants holds no credential",
            &format!(
                "{} bytes of the capture searched; tokens found: {found:?}",
                saved.len()
            ),
            found.is_empty() && !saved.is_empty(),
        );

        // Row 7: an agent run's grant outside its ceiling is denied without an ask.
        let r = run_cli(
            &d.h,
            intents.path(),
            &[
                "agent",
                "grant",
                "--ceiling",
                "own-gitlab",
                "--expires",
                "1h",
                "--run",
                "agent:claude/run-d2",
            ],
        );
        let granted: serde_json::Value = serde_json::from_str(&r.stdout)
            .unwrap_or_else(|e| panic!("forge agent grant: {e}\n{}{}", r.stdout, r.stderr));
        let delegation = granted
            .get("delegation")
            .and_then(|d| d.get("granted_by"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| panic!("forge agent grant missing granted_by: {}", r.stdout))
            .to_owned();
        let r = run_cli(
            &d.h,
            intents.path(),
            &[
                "mcp",
                "call",
                ACCESS_GRANT_V1,
                r#"{"machine": "docker/src", "destination": "model"}"#,
                "--key",
                "run-grant-model",
                "--delegation",
                &delegation,
            ],
        );
        let (decided, dec_data) =
            d.h.do_request("GET", "/v1/views/decisions", None)
                .expect("GET /v1/views/decisions");
        let dec_text = String::from_utf8_lossy(&dec_data);
        let asks = dec_text.matches(ACCESS_GRANT_V1).count();
        let text = format!("{} {}", r.stdout, r.stderr)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        row(
            "an agent run's grant outside its ceiling is denied without an ask",
            &format!(
                "{text}; asks naming {ACCESS_GRANT_V1} in the decisions View ({decided}): {asks}"
            ),
            text.contains("SW_DECISION_CEILING") && asks == 0,
        );

        // Access View via `somewhere access list -o json`.
        let r = run_cli(&d.h, intents.path(), &["access", "list", "-o", "json"]);
        let leaks_token = tokens.all().iter().any(|t| r.stdout.contains(t));
        row(
            "forge access list reads the access View",
            &format!("{} bytes", r.stdout.len()),
            r.success()
                && r.stdout
                    .contains(&format!("grant:machine:{BROKER_INSTANCE}/src/gitlab"))
                && !leaks_token,
        );
        measures_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(format!(
                "The stand-in served gitlab {}, model {}, basic-api {} and proget {} requests.",
                server.count("gitlab"),
                server.count("model"),
                server.count("basic-api"),
                server.count("proget"),
            ));
    });
    finished_slot.store(true, Ordering::Release);
    gate.finish();
}

#[test]
fn test_await_listening_waits_for_a_listener_that_opens_late() {
    if !Path::new("/proc/net/tcp").exists() {
        eprintln!("skip: no /proc/net/tcp on this host");
        return;
    }
    let probe = TcpListener::bind("127.0.0.1:0").expect("bind probe port");
    let addr = probe.local_addr().expect("probe addr");
    let port = addr.port();
    drop(probe);
    let local = format!("0100007F:{port:04X}");
    let mut reads = 0usize;
    let mut late: Option<TcpListener> = None;
    await_listening(&local, || {
        reads += 1;
        if reads > 1 {
            return std::fs::read_to_string("/proc/net/tcp").expect("read /proc/net/tcp");
        }
        late = Some(TcpListener::bind(addr).expect("bind late listener"));
        format!(
            "0: {local} 0100007F:9C40 01\n1: 0100007F:{:04X} 00000000:0000 0A\n",
            port.saturating_add(1)
        )
    });
    drop(late);
    assert!(
        reads >= 2,
        "the wait took a connection or another port's listener for the listener"
    );
}

#[cfg(unix)]
#[test]
fn test_broker_socket_client_reuses_keep_alive_connection() {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("broker.sock");
    let listener = UnixListener::bind(&sock).expect("bind unix socket");
    let accepted = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            let (stream, _) = listener.accept().expect("accept");
            accepted.fetch_add(1, Ordering::SeqCst);
            let mut reader = BufReader::new(stream);
            for i in 0..2 {
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).expect("read header") > 0);
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut buf = vec![0u8; content_len];
                    reader.read_exact(&mut buf).expect("read body");
                }
                let resp = if i == 0 {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello"
                } else {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nworld\r\n0\r\nX-Trailer: ok\r\n\r\n"
                };
                reader.get_mut().write_all(resp.as_bytes()).expect("write");
                reader.get_mut().flush().expect("flush");
            }
        });

        let channel = dir.path().display().to_string();
        let mut client = BrokerSocketClient::connect(&channel);
        assert_eq!(
            client.request("GET", "/a", &[], Some(b"{}")),
            (200, "hello".to_owned())
        );
        assert_eq!(
            client.request("GET", "/b", &[], None),
            (200, "world".to_owned())
        );
        server.join().expect("server thread");
    });
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}
