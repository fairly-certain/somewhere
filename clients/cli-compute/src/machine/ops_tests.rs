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
    assert_eq!(cp_args["local_path"], "./app.tgz");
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
