//! Unit tests ensuring `machine exec`, `cp`, and `url` emit strict schema-valid JSON payloads.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde_json::{Value, json};
use sw_client_cli_core::context::{CliCtx, CliIo, GlobalOptions};
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::ExecRunner;

use super::*;
use crate::test_mock::SchemaMockDaemon;

fn keys_of(val: &Value) -> BTreeSet<String> {
    val.as_object().expect("object").keys().cloned().collect()
}

#[test]
fn exec_cp_and_url_emit_strict_schema_valid_payloads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exec_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.exec.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "argv"],
        "properties": {
            "machine": { "type": "string" },
            "argv": { "type": "array" },
            "dir": { "type": "string" },
            "stdin": { "type": "string" },
            "timeout_seconds": { "type": "integer" },
            "stream": { "type": "boolean" },
            "instance": { "type": "string" }
        }
    });
    let transfer_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.transfer.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "direction", "local_path", "remote_path"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "direction": { "type": "string" },
            "local_path": { "type": "string" },
            "remote_path": { "type": "string" },
            "mode": { "type": "integer" },
            "network_scope": { "type": "string" },
            "publish_mode": { "type": "string" }
        }
    });
    let url_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.url.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "port"],
        "properties": {
            "machine": { "type": "string" },
            "port": { "type": "integer" },
            "instance": { "type": "string" }
        }
    });
    let mock = SchemaMockDaemon::start(
        dir.path(),
        &[
            (sw_names::MACHINE_EXEC_V1, exec_schema),
            (sw_names::MACHINE_TRANSFER_V1, transfer_schema),
            (sw_names::MACHINE_URL_V1, url_schema),
        ],
        json!([{
            "current": {
                "machine": "docker/dev-1",
                "provider_instance": "docker",
                "observed": "running",
                "resource": { "id": "res_1", "generation": 3 },
                "fleet": { "name": "dev-1", "provider": "docker", "state": "running" }
            },
            "owner": "local"
        }]),
    );

    let run = |f: fn(&mut CliCtx<'_>, &ArgMatches) -> CliResult<()>, m: ArgMatches| {
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: mock.paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        f(&mut ctx, &m).expect("dispatch");
    };

    run(
        cmd_exec,
        exec_command().get_matches_from([
            "exec",
            "docker/dev-1",
            "--cwd",
            "services/api",
            "--timeout",
            "45s",
            "--no-wait",
            "--",
            "echo",
            "ok",
        ]),
    );
    run(
        cmd_cp,
        cp_command().get_matches_from([
            "cp",
            "./app.tgz",
            "docker/dev-1:/tmp/app.tgz",
            "--mode",
            "0644",
            "--no-network",
            "--no-wait",
        ]),
    );
    run(
        cmd_url,
        url_command().get_matches_from([
            "url",
            "docker/dev-1",
            "--port",
            "3000",
            "--token",
            "--no-wait",
        ]),
    );

    let submitted = mock.submitted.lock().expect("lock").clone();
    assert_eq!(submitted.len(), 3);

    // machine exec: must emit `dir` and `timeout_seconds`, never `cwd` or `timeout_ms`.
    let exec_args = &submitted[0]["arguments"];
    assert_eq!(exec_args["machine"], "docker/dev-1");
    assert_eq!(exec_args["argv"], json!(["echo", "ok"]));
    assert_eq!(exec_args["dir"], "services/api");
    assert_eq!(exec_args["timeout_seconds"], 45);
    assert!(!keys_of(exec_args).contains("cwd"));
    assert!(!keys_of(exec_args).contains("timeout_ms"));

    // machine cp: must emit `machine`, `direction`, `local_path`, `remote_path`, numeric `mode`.
    let cp_args = &submitted[1]["arguments"];
    assert_eq!(cp_args["machine"], "docker/dev-1");
    assert_eq!(cp_args["direction"], "upload");
    let local_path = cp_args["local_path"].as_str().expect("local_path");
    assert!(
        std::path::Path::new(local_path).is_absolute(),
        "relative local path must be resolved: {local_path}"
    );
    assert!(local_path.ends_with("/app.tgz"));
    assert_eq!(cp_args["remote_path"], "/tmp/app.tgz");
    assert_eq!(cp_args["mode"], 0o644);
    assert_eq!(cp_args["network_scope"], "local_only");
    assert!(!keys_of(cp_args).contains("source"));
    assert!(!keys_of(cp_args).contains("destination"));
    assert!(!keys_of(cp_args).contains("resume"));

    // machine url: must NOT emit `token` field.
    let url_args = &submitted[2]["arguments"];
    assert_eq!(url_args["machine"], "docker/dev-1");
    assert_eq!(url_args["port"], 3000);
    assert_eq!(url_args["instance"], "docker");
    assert!(!keys_of(url_args).contains("token"));

    mock.stop();
}

#[test]
fn wait_service_and_cp_enforce_schema_and_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exec_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.exec.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "argv"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "argv": { "type": "array" },
            "timeout_seconds": { "type": "integer" }
        }
    });
    let inspect_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.service.inspect.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "slot"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "slot": { "type": "string" }
        }
    });
    let stop_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.service.stop.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "slot"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "slot": { "type": "string" }
        }
    });
    let ready_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.service.ready.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "slot"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "slot": { "type": "string" }
        }
    });
    let ensure_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.service.ensure.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "slot", "argv"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "slot": { "type": "string" },
            "argv": { "type": "array" }
        }
    });
    let mock = SchemaMockDaemon::start(
        dir.path(),
        &[
            (sw_names::MACHINE_EXEC_V1, exec_schema),
            (sw_names::MACHINE_SERVICE_INSPECT_V1, inspect_schema),
            (sw_names::MACHINE_SERVICE_STOP_V1, stop_schema),
            (sw_names::MACHINE_SERVICE_READY_V1, ready_schema),
            (sw_names::MACHINE_SERVICE_ENSURE_V1, ensure_schema),
        ],
        json!([{
            "current": {
                "machine": "docker/dev-1",
                "provider_instance": "docker",
                "observed": "running",
                "resource": { "id": "res_1", "generation": 3 },
                "fleet": { "name": "dev-1", "provider": "docker", "state": "running" }
            },
            "owner": "local"
        }]),
    );

    let run = |f: fn(&mut CliCtx<'_>, &ArgMatches) -> CliResult<()>, m: ArgMatches| {
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format: Format::Json,
                output: "json".to_owned(),
                ..GlobalOptions::default()
            },
            daemon: mock.paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        f(&mut ctx, &m)
    };

    // Unknown service action fails closed.
    let err = run(
        cmd_service,
        service_command().get_matches_from(["service", "docker/dev-1", "bogus", "web"]),
    )
    .expect_err("unknown action must fail");
    assert_eq!(err.code, "SW_SERVICE_ACTION_INVALID");

    // Start without argv fails closed.
    let err = run(
        cmd_service,
        service_command().get_matches_from(["service", "docker/dev-1", "start", "web"]),
    )
    .expect_err("start without argv must fail");
    assert_eq!(err.code, "SW_SERVICE_ARGV_REQUIRED");

    // cp --resume fails closed.
    let err = run(
        cmd_cp,
        cp_command().get_matches_from([
            "cp",
            "./local.tgz",
            "docker/dev-1:/tmp/local.tgz",
            "--resume",
        ]),
    )
    .expect_err("--resume must fail closed");
    assert_eq!(err.code, "SW_CP_RESUME_UNSUPPORTED");

    // cp cross-machine fails closed.
    let err = run(
        cmd_cp,
        cp_command().get_matches_from(["cp", "docker/dev-1:/a", "docker/dev-2:/b"]),
    )
    .expect_err("cross-machine copy must fail closed");
    assert_eq!(err.code, "SW_CP_UNSUPPORTED");

    // Valid calls emit exact schema-valid fields (no component/action, wait uses machine.exec.v1).
    let _ = run(
        cmd_wait,
        wait_command().get_matches_from([
            "wait",
            "docker/dev-1",
            "--port",
            "8080",
            "--path",
            "/healthz",
        ]),
    );
    let _ = run(
        cmd_service,
        service_command().get_matches_from(["service", "docker/dev-1", "inspect", "web"]),
    );
    let _ = run(
        cmd_service,
        service_command().get_matches_from(["service", "docker/dev-1", "stop", "web"]),
    );
    let _ = run(
        cmd_service,
        service_command().get_matches_from(["service", "docker/dev-1", "ready", "web"]),
    );
    let _ = run(
        cmd_service,
        service_command().get_matches_from([
            "service",
            "docker/dev-1",
            "start",
            "web",
            "--",
            "/bin/web",
            "--port",
            "8080",
        ]),
    );

    let submitted = mock.submitted.lock().expect("lock").clone();
    assert_eq!(submitted.len(), 5);
    assert_eq!(submitted[0]["capability"], sw_names::MACHINE_EXEC_V1);
    assert!(submitted[0]["arguments"]["argv"].is_array());
    assert!(!keys_of(&submitted[0]["arguments"]).contains("port"));

    for (idx, cap) in [
        (1, sw_names::MACHINE_SERVICE_INSPECT_V1),
        (2, sw_names::MACHINE_SERVICE_STOP_V1),
        (3, sw_names::MACHINE_SERVICE_READY_V1),
        (4, sw_names::MACHINE_SERVICE_ENSURE_V1),
    ] {
        assert_eq!(submitted[idx]["capability"], cap);
        let args = &submitted[idx]["arguments"];
        assert_eq!(args["machine"], "docker/dev-1");
        assert_eq!(args["slot"], "web");
        assert!(!keys_of(args).contains("component"));
        assert!(!keys_of(args).contains("action"));
    }
    assert_eq!(
        submitted[4]["arguments"]["argv"],
        json!(["/bin/web", "--port", "8080"])
    );

    mock.stop();
}

#[test]
fn wait_fails_on_nonzero_status_in_json_mode() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exec_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.exec.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "argv"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "argv": { "type": "array" },
            "timeout_seconds": { "type": "integer" }
        }
    });
    let mock = SchemaMockDaemon::start_with_exec_result(
        dir.path(),
        &[(sw_names::MACHINE_EXEC_V1, exec_schema)],
        json!([{
            "current": {
                "machine": "docker/dev-1",
                "provider_instance": "docker",
                "observed": "running",
                "resource": { "id": "res_1", "generation": 3 },
                "fleet": { "name": "dev-1", "provider": "docker", "state": "running" }
            },
            "owner": "local"
        }]),
        Some(json!({ "status": 1, "stdout": "", "stderr": "connection refused\n" })),
    );

    for fmt in [Format::Json, Format::Yaml, Format::Quiet, Format::Table] {
        let mut stdin = std::io::empty();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut ctx = CliCtx {
            opts: GlobalOptions {
                format: fmt,
                output: fmt.as_str().to_owned(),
                ..GlobalOptions::default()
            },
            daemon: mock.paths.clone(),
            runner: Arc::new(ExecRunner),
            io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
            cancel: Arc::new(AtomicBool::new(false)),
        };
        let err = cmd_wait(
            &mut ctx,
            &wait_command().get_matches_from(["wait", "docker/dev-1", "--port", "8080"]),
        )
        .expect_err("non-zero wait probe must fail in all output modes");
        assert_eq!(err.code, "SW_WAIT_TIMEOUT", "fmt={fmt:?}");
        assert_eq!(err.status, 1, "fmt={fmt:?}");
    }
    mock.stop();
}

#[test]
fn service_restart_emits_stop_then_ensure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stop_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.service.stop.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "slot"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "slot": { "type": "string" }
        }
    });
    let ensure_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.service.ensure.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "slot", "argv"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "slot": { "type": "string" },
            "argv": { "type": "array" }
        }
    });
    let mock = SchemaMockDaemon::start(
        dir.path(),
        &[
            (sw_names::MACHINE_SERVICE_STOP_V1, stop_schema),
            (sw_names::MACHINE_SERVICE_ENSURE_V1, ensure_schema),
        ],
        json!([{
            "current": {
                "machine": "docker/dev-1",
                "provider_instance": "docker",
                "observed": "running",
                "resource": { "id": "res_1", "generation": 3 },
                "fleet": { "name": "dev-1", "provider": "docker", "state": "running" }
            },
            "owner": "local"
        }]),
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
        daemon: mock.paths.clone(),
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    cmd_service(
        &mut ctx,
        &service_command().get_matches_from([
            "service",
            "docker/dev-1",
            "restart",
            "web",
            "--",
            "/bin/web",
            "--port",
            "8080",
        ]),
    )
    .expect("restart");

    let submitted = mock.submitted.lock().expect("lock").clone();
    assert_eq!(submitted.len(), 2);
    assert_eq!(
        submitted[0]["capability"],
        sw_names::MACHINE_SERVICE_STOP_V1
    );
    assert_eq!(
        submitted[0]["arguments"],
        json!({ "machine": "docker/dev-1", "instance": "docker", "slot": "web" })
    );
    assert_eq!(
        submitted[1]["capability"],
        sw_names::MACHINE_SERVICE_ENSURE_V1
    );
    assert_eq!(
        submitted[1]["arguments"],
        json!({ "machine": "docker/dev-1", "instance": "docker", "slot": "web", "argv": ["/bin/web", "--port", "8080"] })
    );
    mock.stop();
}

#[path = "ops_tests/resolve_tests.rs"]
mod resolve_tests;

#[test]
fn exec_nonzero_exit_in_json_mode_prints_document_and_exits_with_status() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exec_schema: Value = serde_json::from_str(
        r#"{
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "sw:machine.exec.v1/in",
            "type": "object",
            "additionalProperties": false,
            "required": ["machine", "argv"],
            "properties": {
                "machine": { "type": "string" },
                "instance": { "type": "string" },
                "argv": { "type": "array" },
                "dir": { "type": "string" },
                "timeout_seconds": { "type": "integer" }
            }
        }"#,
    )
    .expect("schema");
    let machines: Value = serde_json::from_str(
        r#"[{
            "current": {
                "machine": "docker/dev-1",
                "provider_instance": "docker",
                "observed": "running",
                "resource": { "id": "res_1", "generation": 3 },
                "fleet": { "name": "dev-1", "provider": "docker", "state": "running" }
            },
            "owner": "local"
        }]"#,
    )
    .expect("machines");
    let result: Value =
        serde_json::from_str(r#"{"status": 7, "stdout": "partial\n", "stderr": "boom\n"}"#)
            .expect("result");
    let mock = SchemaMockDaemon::start_with_exec_result(
        dir.path(),
        &[(sw_names::MACHINE_EXEC_V1, exec_schema)],
        machines,
        Some(result),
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
        daemon: mock.paths.clone(),
        runner: Arc::new(ExecRunner),
        io: CliIo::new(&mut stdin, &mut stdout, &mut stderr),
        cancel: Arc::new(AtomicBool::new(false)),
    };
    let err = cmd_exec(
        &mut ctx,
        &exec_command().get_matches_from(["exec", "docker/dev-1", "--", "false"]),
    )
    .expect_err("non-zero command must fail");
    assert_eq!(err.code, "SW_EXEC_FAILED");
    assert_eq!(err.status, 7);
    let doc: Value = serde_json::from_slice(&stdout).expect("valid json document on stdout");
    assert_eq!(doc["result"]["status"], 7);
    mock.stop();
}
