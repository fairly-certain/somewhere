//! Unit tests for `mobile session open` ambiguity and liveness validation.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use sw_client_cli_core::context::{CliCtx, CliIo, DaemonPaths, GlobalOptions};
use sw_client_cli_core::error::CliResult;
use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec};

use super::*;
use crate::mobile::{MOBILE_STATE_FILE, MobileManifest, MobileSession, save_mobile_manifest};

#[derive(Debug)]
struct ScriptedRunner {
    replies: Mutex<VecDeque<CommandOutput>>,
}

impl CommandRunner for ScriptedRunner {
    fn run(&self, _spec: &CommandSpec) -> CliResult<CommandOutput> {
        Ok(self
            .replies
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or(CommandOutput {
                code: 1,
                success: false,
                stdout: Vec::new(),
                stderr: b"adb offline".to_vec(),
            }))
    }

    fn run_interactive(&self, _spec: &CommandSpec) -> CliResult<i32> {
        Ok(0)
    }
}

fn dummy_session(target: &str) -> MobileSession {
    MobileSession {
        platform: "android".to_owned(),
        ios_owner: String::new(),
        target: target.to_owned(),
        provider: "boat-android-emu".to_owned(),
        repo_dir: String::new(),
        branch: String::new(),
        source_sha256: String::new(),
        apk_path: String::new(),
        created_at: String::new(),
        pending: false,
        create_intent_key: String::new(),
        create_operation_id: String::new(),
        next_action: String::new(),
        resource_id: "res_1".to_owned(),
        external_id: "ext_1".to_owned(),
        generation: 1,
        emulators: Vec::new(),
    }
}

#[cfg(test)]
#[test]
fn liveness_reads_the_bound_guests_retained_stdout_or_reports_its_reference() {
    use crate::test_mock::SchemaMockDaemon;
    use serde_json::json;
    let schema = json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "$id":"sw:machine.exec.v1/in",
        "type":"object", "additionalProperties":false,
        "required":["machine","instance","argv"],
        "properties":{
            "machine":{"const":"boat-android-emu/dup"},
            "instance":{"const":"boat-android-emu"},
            "argv":{"const":["/usr/local/bin/sw-android-emu.sh","liveness"]}
        }
    });
    let bound = dummy_session("boat-android-emu/dup");
    let report = json!({"boot_id":"5f2a1c3e-9b4d-4e6f-8a7b-0c1d2e3f4a5b","note":"ü".repeat(2400)});
    let text = report.to_string();
    let id = "ev_01M6GZ0NM81S1D9JQ8GS4GHR6F";
    for retained in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let daemon = SchemaMockDaemon::start_with_exec_evidence(
            dir.path(),
            &[(sw_names::MACHINE_EXEC_V1, schema.clone())],
            json!([]),
            Some(
                json!({"status":0,"stdout":{"artifact":id,"selector":"/stdout","omitted_bytes":text.len()}}),
            ),
            retained.then(|| (id, text.clone())),
        );
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions::default(),
            daemon: daemon.paths.clone(),
            runner: Arc::new(ScriptedRunner {
                replies: Mutex::new(VecDeque::new()),
            }),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let result = fetch_android_liveness(&mut ctx, &bound);
        let sent = daemon.submitted.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["arguments"]["machine"], bound.target);
        assert_eq!(sent[0]["arguments"]["instance"], bound.provider);
        drop(sent);
        daemon.stop();
        if retained {
            assert_eq!(result.unwrap(), report);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.code, "SW_EXEC_OUTPUT_UNHYDRATED");
            assert!(error.message.contains(id));
        }
    }
}

#[cfg(test)]
#[test]
fn rollback_and_down_preserve_the_bound_android_instance() {
    let session = dummy_session("boat-android-emu/dup");
    assert_eq!(
        serde_json::to_value(session.delete_args()).expect("delete arguments"),
        serde_json::json!({
            "machine":"boat-android-emu/dup", "instance":"boat-android-emu", "force":true
        })
    );
}

#[test]
fn session_open_refuses_missing_and_ambiguous_bindings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_dir = dir.path().join("state");
    let paths = DaemonPaths {
        socket: dir.path().join("sw.sock"),
        store: state_dir.join("client.sqlite"),
        intents: state_dir.join("intents"),
        state_dir: state_dir.clone(),
        context_name: "default".to_owned(),
        explicit_context: None,
    };
    let runner: Arc<dyn CommandRunner> = Arc::new(ScriptedRunner {
        replies: Mutex::new(VecDeque::new()),
    });

    // No bindings at all -> SW_MOBILE_UNBOUND.
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = CliCtx {
        opts: GlobalOptions::default(),
        daemon: paths.clone(),
        runner: runner.clone(),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let m = session_command().get_matches_from(["session", "open"]);
    assert_eq!(
        dispatch_session(&mut ctx, &m).expect_err("empty").code,
        "SW_MOBILE_UNBOUND"
    );

    // Two Android bindings without --target -> SW_MOBILE_UNBOUND (ambiguous).
    let manifest = MobileManifest {
        worktree_path: dir.path().display().to_string(),
        sessions: vec![
            dummy_session("boat-android-emu/a1"),
            dummy_session("boat-android-emu/a2"),
        ],
    };
    save_mobile_manifest(&state_dir.join(MOBILE_STATE_FILE), &manifest).expect("save manifest");
    let mut stdin2 = std::io::empty();
    let mut ctx2 = CliCtx {
        opts: GlobalOptions::default(),
        daemon: paths,
        runner,
        io: CliIo::new(&mut stdin2, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    assert_eq!(
        dispatch_session(&mut ctx2, &m).expect_err("ambiguous").code,
        "SW_MOBILE_UNBOUND"
    );
}

#[test]
fn session_open_local_refuses_offline_or_invalid_boot_id() {
    let dir = tempfile::tempdir().expect("tempdir");
    let paths = DaemonPaths {
        socket: dir.path().join("sw.sock"),
        store: dir.path().join("client.sqlite"),
        intents: dir.path().join("intents"),
        state_dir: dir.path().to_path_buf(),
        context_name: "default".to_owned(),
        explicit_context: None,
    };

    // Offline adb -> SW_MOBILE_NOT_READY (never fabricates UUID).
    let offline = Arc::new(ScriptedRunner {
        replies: Mutex::new(VecDeque::new()),
    });
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut ctx = CliCtx {
        opts: GlobalOptions::default(),
        daemon: paths.clone(),
        runner: offline,
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let m = session_command().get_matches_from(["session", "open", "--local", "emulator-5554"]);
    assert_eq!(
        dispatch_session(&mut ctx, &m).expect_err("offline").code,
        "SW_MOBILE_NOT_READY"
    );

    // Online state but invalid boot_id -> SW_MOBILE_NOT_READY.
    let bad_boot = Arc::new(ScriptedRunner {
        replies: Mutex::new(VecDeque::from([
            CommandOutput {
                code: 0,
                success: true,
                stdout: b"device\n".to_vec(),
                stderr: Vec::new(),
            },
            CommandOutput {
                code: 0,
                success: true,
                stdout: b"not valid!!\n".to_vec(),
                stderr: Vec::new(),
            },
        ])),
    });
    let mut stdin2 = std::io::empty();
    let mut ctx2 = CliCtx {
        opts: GlobalOptions::default(),
        daemon: paths,
        runner: bad_boot,
        io: CliIo::new(&mut stdin2, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    assert_eq!(
        dispatch_session(&mut ctx2, &m).expect_err("bad boot").code,
        "SW_MOBILE_NOT_READY"
    );
}

#[cfg(test)]
fn machine_row(name: &str, instance: &str) -> serde_json::Value {
    serde_json::json!({
        "current": {
            "machine": format!("{instance}/{name}"),
            "provider_instance": instance,
            "observed": "running",
            "resource": { "id": "res_1", "generation": 1 },
            "fleet": { "name": name, "provider": "boat-android-emu", "state": "running" }
        },
        "owner": "local"
    })
}

#[cfg(test)]
fn json_ctx<'a>(
    paths: &DaemonPaths,
    stdin: &'a mut std::io::Empty,
    stdout: &'a mut Vec<u8>,
    stderr: &'a mut Vec<u8>,
) -> CliCtx<'a> {
    CliCtx {
        opts: GlobalOptions {
            format: sw_client_cli_core::output::Format::Json,
            output: "json".to_owned(),
            ..GlobalOptions::default()
        },
        daemon: paths.clone(),
        runner: Arc::new(ScriptedRunner {
            replies: Mutex::new(VecDeque::new()),
        }),
        io: CliIo::new(stdin, stdout, stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    }
}

#[cfg(test)]
#[test]
fn up_boot_default_populates_emulators_and_no_boot_skips_it() {
    use crate::mobile::lifecycle::up_command;
    use crate::mobile::probe::{ProvisionRequest, provision_android_sessions};
    use crate::test_mock::SchemaMockDaemon;
    use serde_json::json;

    let default_matches = up_command().get_matches_from(["up"]);
    assert!(!default_matches.get_flag("no-boot"));
    let no_boot_matches = up_command().get_matches_from(["up", "--no-boot"]);
    assert!(no_boot_matches.get_flag("no-boot"));
    let boot_matches = up_command().get_matches_from(["up", "--boot"]);
    assert!(!boot_matches.get_flag("no-boot"));

    let create_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.create.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "instance", "no_credentials"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "no_credentials": { "type": "boolean" }
        }
    });
    let exec_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.exec.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "instance", "argv"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "argv": { "type": "array", "items": { "type": "string" } },
            "timeout_seconds": { "type": "integer" }
        }
    });
    let report = json!({
        "serial": "emulator-5554",
        "boot_id": "5f2a1c3e-9b4d-4e6f-8a7b-0c1d2e3f4a5b",
        "boot_ok": true,
        "state": "ready",
        "controller": "agent",
        "checked_at": "2026-11-03T15:04:05Z"
    });
    let exec_result = json!({
        "status": 0,
        "stdout": report.to_string(),
        "stderr": ""
    });
    let targets = vec!["boat-android-emu/dup".to_owned()];

    for boot in [true, false] {
        let dir = tempfile::tempdir().expect("tempdir");
        let daemon = SchemaMockDaemon::start_with_exec_result(
            dir.path(),
            &[
                (sw_names::MACHINE_CREATE_V1, create_schema.clone()),
                (sw_names::MACHINE_EXEC_V1, exec_schema.clone()),
            ],
            json!([machine_row("dup", "boat-android-emu")]),
            Some(exec_result.clone()),
        );
        let state_file = daemon.paths.state_dir.join(MOBILE_STATE_FILE);
        let mut manifest = MobileManifest {
            worktree_path: dir.path().display().to_string(),
            sessions: Vec::new(),
        };
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = json_ctx(&daemon.paths, &mut stdin, &mut stdout, &mut stderr);
        let created = provision_android_sessions(
            &mut ctx,
            &mut manifest,
            &state_file,
            &ProvisionRequest {
                platform: "android",
                provider: "boat-android-emu",
                planned_targets: &targets,
                branches: &[],
                default_branch: "",
                repo_dir: "",
                apk_path: "",
                boot,
            },
        )
        .expect("provision");
        assert_eq!(created.len(), 1);
        let saved =
            crate::mobile::load_mobile_manifest(&state_file, dir.path()).expect("load manifest");
        if boot {
            assert_eq!(created[0].emulators.len(), 1);
            assert_eq!(created[0].emulators[0].serial, "emulator-5554");
            assert_eq!(created[0].emulators[0].state, "ready");
            assert_eq!(
                created[0].emulators[0].boot_id,
                "5f2a1c3e-9b4d-4e6f-8a7b-0c1d2e3f4a5b"
            );
            assert_eq!(saved.sessions[0].emulators[0].serial, "emulator-5554");
            let sent = daemon.submitted.lock().expect("submitted");
            assert_eq!(sent.len(), 3);
            assert_eq!(sent[0]["capability"], sw_names::MACHINE_CREATE_V1);
            assert_eq!(sent[1]["capability"], sw_names::MACHINE_EXEC_V1);
            assert_eq!(
                sent[1]["arguments"]["argv"],
                json!(["/usr/local/bin/sw-android-emu.sh", "start"])
            );
            assert_eq!(
                sent[2]["arguments"]["argv"],
                json!(["/usr/local/bin/sw-android-emu.sh", "liveness"])
            );
        } else {
            assert!(created[0].emulators.is_empty());
            assert!(saved.sessions[0].emulators.is_empty());
            let sent = daemon.submitted.lock().expect("submitted");
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0]["capability"], sw_names::MACHINE_CREATE_V1);
        }
        daemon.stop();
    }
}

#[cfg(test)]
#[test]
fn liveness_probes_live_by_default_and_cached_opt_in_echoes_binding() {
    use crate::test_mock::SchemaMockDaemon;
    use serde_json::json;

    let dir = tempfile::tempdir().expect("tempdir");
    let exec_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.exec.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "instance", "argv"],
        "properties": {
            "machine": { "const": "boat-android-emu/dup" },
            "instance": { "const": "boat-android-emu" },
            "argv": { "const": ["/usr/local/bin/sw-android-emu.sh", "liveness"] }
        }
    });
    let report = json!({
        "serial": "emulator-5554",
        "boot_id": "5f2a1c3e-9b4d-4e6f-8a7b-0c1d2e3f4a5b",
        "state": "ready",
        "transport_ok": true,
        "boot_ok": true
    });
    let daemon = SchemaMockDaemon::start_with_exec_result(
        dir.path(),
        &[(sw_names::MACHINE_EXEC_V1, exec_schema)],
        json!([]),
        Some(json!({ "status": 0, "stdout": report.to_string(), "stderr": "" })),
    );
    let manifest = MobileManifest {
        worktree_path: dir.path().display().to_string(),
        sessions: vec![dummy_session("boat-android-emu/dup")],
    };
    save_mobile_manifest(&daemon.paths.state_dir.join(MOBILE_STATE_FILE), &manifest)
        .expect("save manifest");

    let live_matches = liveness_command().get_matches_from(["liveness"]);
    assert!(!live_matches.get_flag("cached"));
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    {
        let mut ctx = json_ctx(&daemon.paths, &mut stdin, &mut stdout, &mut stderr);
        cmd_liveness(&mut ctx, &live_matches).expect("live liveness");
    }
    let live_out: serde_json::Value = serde_json::from_slice(&stdout).expect("live json");
    assert_eq!(live_out["action"], "liveness");
    assert_eq!(live_out["live"], true);
    assert_eq!(live_out["sessions"][0]["report"]["state"], "ready");
    assert_eq!(live_out["sessions"][0]["target"], "boat-android-emu/dup");
    {
        let sent = daemon.submitted.lock().expect("submitted");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["capability"], sw_names::MACHINE_EXEC_V1);
        assert_eq!(sent[0]["arguments"]["machine"], "boat-android-emu/dup");
        assert_eq!(sent[0]["arguments"]["instance"], "boat-android-emu");
        assert_eq!(
            sent[0]["arguments"]["argv"],
            json!(["/usr/local/bin/sw-android-emu.sh", "liveness"])
        );
    }

    let cached_matches = liveness_command().get_matches_from(["liveness", "--cached"]);
    assert!(cached_matches.get_flag("cached"));
    let mut stdin2 = std::io::empty();
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    {
        let mut ctx = json_ctx(&daemon.paths, &mut stdin2, &mut stdout2, &mut stderr2);
        cmd_liveness(&mut ctx, &cached_matches).expect("cached liveness");
    }
    let cached_out: serde_json::Value = serde_json::from_slice(&stdout2).expect("cached json");
    assert_eq!(cached_out["action"], "liveness");
    assert!(cached_out.get("live").is_none());
    assert_eq!(cached_out["sessions"][0]["target"], "boat-android-emu/dup");
    assert_eq!(daemon.submitted.lock().expect("submitted").len(), 1);
    daemon.stop();
}

#[cfg(test)]
#[test]
fn cdp_starts_chrome_forwards_loopback_without_wait_and_verifies_version() {
    use crate::mobile::cdp::{cdp_command, cmd_cdp};
    use crate::test_mock::SchemaMockDaemon;
    use serde_json::json;
    use std::io::{Read as _, Write as _};

    let listener =
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("bind cdp listener");
    let port = listener.local_addr().expect("local addr").port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept cdp probe");
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]);
        assert!(
            request.starts_with("GET /json/version HTTP/1.1\r\n"),
            "{request}"
        );
        let body = json!({
            "Browser": "Chrome/131.0.0.0",
            "Protocol-Version": "1.3"
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(response.as_bytes())
            .expect("write response");
        stream.flush().expect("flush response");
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let exec_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.exec.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "instance", "argv"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "argv": { "type": "array", "items": { "type": "string" } },
            "timeout_seconds": { "type": "integer" }
        }
    });
    let forward_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.forward.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "instance", "guest_port", "listen_host", "listen_port"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "guest_port": { "type": "integer" },
            "listen_host": { "const": "127.0.0.1" },
            "listen_port": { "type": "integer" }
        }
    });
    let start_report = json!({
        "serial": "emulator-5554",
        "boot_id": "5f2a1c3e-9b4d-4e6f-8a7b-0c1d2e3f4a5b",
        "port": 9222,
        "forward": "tcp:9222",
        "target": "localabstract:chrome_devtools_remote",
        "status": "ready"
    });
    let daemon = SchemaMockDaemon::start_with_exec_result(
        dir.path(),
        &[
            (sw_names::MACHINE_EXEC_V1, exec_schema),
            (sw_names::MACHINE_FORWARD_V1, forward_schema),
        ],
        json!([machine_row("dup", "boat-android-emu")]),
        Some(json!({ "status": 0, "stdout": start_report.to_string(), "stderr": "" })),
    );
    let manifest = MobileManifest {
        worktree_path: dir.path().display().to_string(),
        sessions: vec![dummy_session("boat-android-emu/dup")],
    };
    save_mobile_manifest(&daemon.paths.state_dir.join(MOBILE_STATE_FILE), &manifest)
        .expect("save manifest");

    let matches = cdp_command().get_matches_from(["cdp", "--port", &port.to_string()]);
    let mut stdin = std::io::empty();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    {
        let mut ctx = json_ctx(&daemon.paths, &mut stdin, &mut stdout, &mut stderr);
        cmd_cdp(&mut ctx, &matches).expect("cdp");
    }
    let out: serde_json::Value = serde_json::from_slice(&stdout).expect("cdp json");
    assert_eq!(out["action"], "cdp");
    assert_eq!(out["listen_host"], "127.0.0.1");
    assert_eq!(out["listen_port"], port);
    assert_eq!(out["guest_port"], 9222);
    assert_eq!(out["state"], "accepted");
    assert_eq!(out["version"]["Browser"], "Chrome/131.0.0.0");

    let sent = daemon.submitted.lock().expect("submitted");
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["capability"], sw_names::MACHINE_EXEC_V1);
    assert_eq!(
        sent[0]["arguments"]["argv"],
        json!([
            "/usr/local/bin/sw-android-emu.sh",
            "chrome-cdp-start",
            "9222"
        ])
    );
    assert_eq!(sent[1]["capability"], sw_names::MACHINE_FORWARD_V1);
    let fwd = &sent[1]["arguments"];
    assert_eq!(fwd["machine"], "boat-android-emu/dup");
    assert_eq!(fwd["instance"], "boat-android-emu");
    assert_eq!(fwd["guest_port"], 9222);
    assert_eq!(fwd["listen_host"], "127.0.0.1");
    assert_eq!(fwd["listen_port"], port);
    assert_eq!(
        fwd.as_object().expect("forward object").len(),
        5,
        "forward payload must carry only schema fields"
    );
    drop(sent);
    daemon.stop();
    server.join().expect("cdp probe server");
}
