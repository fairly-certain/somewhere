//! Wire tests: a machine reference resolves to exactly one provider instance, and cp/exec
//! submit that instance so a sibling of the same kind can never take the write.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use clap::ArgMatches;
use serde_json::json;
use sw_client_cli_core::context::{CliCtx, CliIo, GlobalOptions};
use sw_client_cli_core::error::CliResult;
use sw_client_cli_core::output::Format;
use sw_client_cli_core::process::ExecRunner;

use crate::machine::ops::{cmd_cp, cmd_exec, cp_command, exec_command};
use crate::test_mock::SchemaMockDaemon;

#[cfg(test)]
fn machine_schema(capability: &str) -> serde_json::Value {
    // This daemon refuses missing instance IDs and extra keys, independently
    // of the generated types used to construct the requests.
    json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "$id":format!("sw:{capability}/in"),
        "type":"object", "additionalProperties":false,
        "required":["machine","instance"],
        "properties":{"machine":{"type":"string"}, "instance":{"type":"string"}}
    })
}

#[cfg(test)]
#[test]
fn machine_commands_submit_the_exact_instance_even_on_legacy_rows() {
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
            "argv": { "type": "array" },
            "timeout_seconds": { "type": "integer" }
        }
    });
    let transfer_schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "sw:machine.transfer.v1/in",
        "type": "object",
        "additionalProperties": false,
        "required": ["machine", "instance", "direction", "local_path", "remote_path"],
        "properties": {
            "machine": { "type": "string" },
            "instance": { "type": "string" },
            "direction": { "type": "string" },
            "local_path": { "type": "string" },
            "remote_path": { "type": "string" }
        }
    });
    let row = |instance: &str, name: &str, host: &str, id: &str| {
        json!({
            "current": {
                "machine": format!("boat/{name}"),
                "provider_instance": instance,
                "observed": "running",
                "resource": { "id": id, "generation": 1 },
                "fleet": { "name": name, "provider": "boat", "state": "running" }
            },
            "owner": host
        })
    };
    let mut schemas = vec![
        (sw_names::MACHINE_EXEC_V1, exec_schema),
        (sw_names::MACHINE_TRANSFER_V1, transfer_schema),
    ];
    for capability in [
        sw_names::MACHINE_START_V1,
        sw_names::MACHINE_STOP_V1,
        sw_names::MACHINE_DELETE_V1,
        sw_names::MACHINE_CHECKPOINT_V1,
        sw_names::GUEST_UPGRADE_V1,
        sw_names::DIAGNOSIS_NETWORK_V1,
    ] {
        let mut schema = machine_schema(capability);
        if [
            sw_names::MACHINE_START_V1,
            sw_names::MACHINE_STOP_V1,
            sw_names::MACHINE_DELETE_V1,
        ]
        .contains(&capability)
        {
            schema["properties"]["resource_generation"] = json!({"type":"integer"});
        }
        schemas.push((capability, schema));
    }
    let mut forward = machine_schema(sw_names::MACHINE_FORWARD_V1);
    for key in ["guest_port", "listen_port"] {
        forward["properties"][key] = json!({"type":"integer"});
    }
    forward["properties"]["listen_host"] = json!({"type":"string"});
    schemas.push((sw_names::MACHINE_FORWARD_V1, forward));
    let mock = SchemaMockDaemon::start_with_exec_result(
        dir.path(),
        &schemas,
        json!([
            row("boat", "dup", "host-a", "res_1"),
            row("boat", "one", "host-a", "res_2"),
            row("boat-android-emu", "dup", "host-b", "res_3"),
            row("boat-android-emu", "solo", "host-b", "res_4"),
        ]),
        Some(json!({"status":0, "stdout":"ok", "stderr":""})),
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

    // A bare name on two hosts is refused until the host or the instance is named.
    let err = run(
        cmd_cp,
        cp_command().get_matches_from(["cp", "./a", "dup:/tmp/a", "--no-wait"]),
    )
    .expect_err("bare name on two hosts");
    assert_eq!(err.code, "SW_MACHINE_AMBIGUOUS");
    assert!(err.message.contains("boat/dup"), "{}", err.message);
    assert!(
        err.message.contains("boat-android-emu/dup"),
        "{}",
        err.message
    );

    // An explicit instance that does not list the name is not found, never its sibling.
    let err = run(
        cmd_cp,
        cp_command().get_matches_from(["cp", "./a", "boat/solo:/tmp/a", "--no-wait"]),
    )
    .expect_err("explicit instance");
    assert_eq!(err.code, "SW_MACHINE_NOT_FOUND", "{}", err.message);

    let dispatch = |args: &[&str]| {
        run(
            crate::machine::dispatch,
            crate::machine::command()
                .get_matches_from(std::iter::once("machine").chain(args.iter().copied())),
        )
    };
    let error = dispatch(&[
        "capture",
        "daytona/dup",
        "--instance",
        "boat-android-emu",
        "--no-wait",
    ])
    .expect_err("wrong provider for the explicit instance");
    assert_eq!(error.code, "SW_MACHINE_NAME_INVALID");
    assert!(mock.submitted.lock().expect("lock").is_empty());

    // --host picks the observer, and the wire carries the canonical ref and instance.
    run(
        cmd_cp,
        cp_command().get_matches_from(["cp", "./a", "dup:/tmp/a", "--host", "host-b", "--no-wait"]),
    )
    .expect("canonical machine submission");
    run(
        cmd_cp,
        cp_command().get_matches_from(["cp", "boat/one:/tmp/a", "./a", "--no-wait"]),
    )
    .expect("canonical machine submission");
    run(
        cmd_cp,
        cp_command().get_matches_from(["cp", "boat-android-emu/dup:/tmp/a", "./a", "--no-wait"]),
    )
    .expect("canonical machine submission");
    run(
        cmd_exec,
        exec_command().get_matches_from([
            "exec",
            "boat-android-emu/dup",
            "--no-wait",
            "--",
            "echo",
            "ok",
        ]),
    )
    .expect("canonical machine submission");

    let target = "boat-android-emu/dup";
    let cases: &[(&str, &[&str])] = &[
        (
            sw_names::MACHINE_CHECKPOINT_V1,
            &[
                "capture",
                "dup",
                "--instance",
                "boat-android-emu",
                "--no-wait",
            ],
        ),
        (sw_names::MACHINE_START_V1, &["wake", target, "--no-wait"]),
        (sw_names::MACHINE_STOP_V1, &["stop", target, "--no-wait"]),
        (
            sw_names::MACHINE_DELETE_V1,
            &["destroy", target, "--yes", "--no-wait"],
        ),
        (
            sw_names::MACHINE_FORWARD_V1,
            &["forward", target, "8080", "--no-wait"],
        ),
        (
            sw_names::GUEST_UPGRADE_V1,
            &["upgrade-guest", target, "--no-wait"],
        ),
        (sw_names::DIAGNOSIS_NETWORK_V1, &["diagnose", target]),
        (
            sw_names::MACHINE_EXEC_V1,
            &["exec", "dup", "--host", "host-b", "--", "echo", "ok"],
        ),
        (sw_names::MACHINE_EXEC_V1, &["wait", target]),
        (sw_names::MACHINE_EXEC_V1, &["top", target]),
        (sw_names::MACHINE_EXEC_V1, &["kill", target, "123"]),
    ];
    for (_, args) in cases {
        dispatch(args).unwrap_or_else(|e| panic!("dispatch {args:?}: {e:?}"));
    }
    let submitted = mock.submitted.lock().expect("lock").clone();
    assert_eq!(submitted.len(), 4 + cases.len(), "{submitted:#?}");
    assert_eq!(submitted[0]["arguments"]["machine"], "boat-android-emu/dup");
    assert_eq!(submitted[0]["arguments"]["instance"], "boat-android-emu");
    assert_eq!(submitted[0]["arguments"]["direction"], "upload");
    assert_eq!(submitted[1]["arguments"]["machine"], "boat/one");
    assert_eq!(submitted[1]["arguments"]["instance"], "boat");
    assert_eq!(submitted[2]["arguments"]["direction"], "download");
    assert_eq!(submitted[2]["arguments"]["machine"], "boat-android-emu/dup");
    assert_eq!(submitted[3]["capability"], sw_names::MACHINE_EXEC_V1);
    assert_eq!(submitted[3]["arguments"]["machine"], "boat-android-emu/dup");
    assert_eq!(submitted[3]["arguments"]["instance"], "boat-android-emu");
    for ((capability, args), req) in cases.iter().zip(&submitted[4..]) {
        assert_eq!(req["capability"], *capability, "{args:?}");
        assert_eq!(req["arguments"]["machine"], target, "{args:?}");
        assert_eq!(req["arguments"]["instance"], "boat-android-emu", "{args:?}");
    }
    mock.stop();
}
