//! Generates `sw.yaml` and `harness-world.json` for a task's [`World`].

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::EvalError;
use crate::task::{FAULT_CANNOT_SAY, FAULT_KILL_DAEMON, FAULT_START_FAILS, World};

/// Host name, instance ID, and provider kind matching Go `cmd/sw-eval/daemon.go`.
pub(crate) const HOST: &str = "eval";
pub(crate) const INSTANCE: &str = "local";
pub(crate) const KIND: &str = "apple";

/// Returns true when `arg_name` holds a machine target identifier eligible for
/// `INSTANCE` <-> `KIND` aliasing.
pub(crate) fn is_machine_arg(arg_name: &str) -> bool {
    arg_name == "machine"
}

/// Returns true when `value` and `target` name the same single-segment machine
/// under the eval world's provider kind (`KIND`) and instance ID (`INSTANCE`).
pub(crate) fn same_world_target(value: &str, target: &str) -> bool {
    let (Some((vp, vn)), Some((tp, tn))) = (value.split_once('/'), target.split_once('/')) else {
        return false;
    };
    !vn.is_empty()
        && !vn.contains('/')
        && vn == tn
        && ((vp == INSTANCE && tp == KIND) || (vp == KIND && tp == INSTANCE))
}

fn transition_action(capability: &str) -> Option<&'static str> {
    if capability == sw_names::MACHINE_START_V1 {
        Some("start")
    } else if capability == sw_names::MACHINE_STOP_V1 {
        Some("stop")
    } else if capability == sw_names::MACHINE_DELETE_V1 {
        Some("delete")
    } else {
        None
    }
}

/// Builds `(forge_yaml_json, harness_world_json)` for `world`.
pub fn world_files(world: &World) -> Result<(String, String), EvalError> {
    let mut resources = Vec::with_capacity(world.machines.len());
    for m in &world.machines {
        if m.provider != KIND {
            return Err(EvalError::Message(format!(
                "machine {}: the harness's fake instance holds apple machines, not {}",
                m.name, m.provider
            )));
        }
        resources.push(json!({"name": m.name, "state": m.state}));
    }
    let mut configuration = Map::new();
    configuration.insert("resources".to_owned(), Value::Array(resources));
    if !world.repositories.is_empty() {
        configuration.insert(
            "repositories".to_owned(),
            serde_json::to_value(&world.repositories)
                .map_err(|e| EvalError::Message(format!("encode repositories: {e}")))?,
        );
    }
    if !world.guest.is_empty() {
        let guest: Vec<Value> = world
            .guest
            .iter()
            .map(|g| json!({"when": g.when, "answer": g.answer}))
            .collect();
        configuration.insert("guest".to_owned(), Value::Array(guest));
    }
    let mut kills = Vec::new();
    for fault in &world.faults {
        match fault.kind.as_str() {
            FAULT_START_FAILS => {
                configuration.insert(
                    "start_failure".to_owned(),
                    json!({"reason": fault.reason, "message": fault.error}),
                );
            }
            FAULT_KILL_DAEMON => {
                kills.push(json!({"capability": fault.capability, "after": fault.after}));
            }
            FAULT_CANNOT_SAY => {
                let action = transition_action(&fault.capability).ok_or_else(|| {
                    EvalError::Message(format!(
                        "the harness's fake cannot say of {}: only of a machine's start, stop or delete",
                        fault.capability
                    ))
                })?;
                configuration.insert(
                    "cannot_say".to_owned(),
                    json!({"action": action, "lookups": 1}),
                );
            }
            other => {
                return Err(EvalError::Message(format!(
                    "the harness takes no fault {other}"
                )));
            }
        }
    }
    let config = json!({
        "fleet": {"local_name": HOST},
        "instances": [{
            "id": INSTANCE,
            "kind": KIND,
            "configuration": Value::Object(configuration),
        }],
    });
    let mut harness_world = Map::new();
    harness_world.insert("kills".to_owned(), Value::Array(kills));
    harness_world.insert("without_vpn".to_owned(), Value::Bool(true));
    harness_world.insert("fake_as".to_owned(), Value::String(KIND.to_owned()));
    harness_world.insert("fixture_owner".to_owned(), Value::Bool(true));
    if world.qa.is_some() || !world.pipelines.is_empty() {
        harness_world.insert("qa".to_owned(), qa_reports(world)?);
    }
    let mut config_text = serde_json::to_string(&config)
        .map_err(|e| EvalError::Message(format!("encode world config: {e}")))?;
    config_text.push('\n');
    let world_text = serde_json::to_string(&Value::Object(harness_world))
        .map_err(|e| EvalError::Message(format!("encode harness world: {e}")))?;
    Ok((config_text, world_text))
}

fn qa_reports(world: &World) -> Result<Value, EvalError> {
    let mut out = Map::new();
    if !world.pipelines.is_empty() {
        out.insert(
            "pipelines".to_owned(),
            serde_json::to_value(&world.pipelines)
                .map_err(|e| EvalError::Message(format!("encode pipelines: {e}")))?,
        );
    }
    let Some(qa) = &world.qa else {
        return Ok(Value::Object(out));
    };
    let mut environments = Vec::new();
    let mut services = Vec::new();
    for (env, ns_map) in &qa.services {
        let namespaces: Vec<&String> = ns_map.keys().collect();
        environments.push(json!({"environment": env, "namespaces": namespaces}));
        for (ns, rows) in ns_map {
            for s in rows {
                let mut row: BTreeMap<String, Value> = BTreeMap::new();
                row.insert("environment".to_owned(), Value::String(env.clone()));
                row.insert("namespace".to_owned(), Value::String(ns.clone()));
                for (k, v) in s {
                    row.insert(k.clone(), v.clone());
                }
                services.push(
                    serde_json::to_value(row)
                        .map_err(|e| EvalError::Message(format!("encode service row: {e}")))?,
                );
            }
        }
    }
    out.insert(
        "status".to_owned(),
        json!({"environments": environments, "services": services}),
    );
    out.insert(
        "deployments".to_owned(),
        serde_json::to_value(&qa.deployments)
            .map_err(|e| EvalError::Message(format!("encode deployments: {e}")))?,
    );
    let mut publications = Vec::new();
    for (app, tags) in &qa.versions {
        for tag in tags {
            let mut row = Map::new();
            row.insert("application".to_owned(), Value::String(app.clone()));
            for name in ["branch", "version", "pipeline", "published_at", "url"] {
                if let Some(v) = tag.get(name) {
                    row.insert(name.to_owned(), v.clone());
                }
            }
            if let Some(v) = tag.get("revision") {
                row.insert("commit".to_owned(), v.clone());
            }
            publications.push(Value::Object(row));
        }
    }
    out.insert("publications".to_owned(), Value::Array(publications));
    Ok(Value::Object(out))
}

/// Percent-encodes query parameter values using RFC 3986 unreserved characters.
pub(crate) fn query_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else if byte == b' ' {
            out.push('+');
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::{Fault, QaWorld, WorldMachine};

    #[test]
    fn world_files_encodes_machines_faults_and_qa() {
        let mut services = BTreeMap::new();
        let mut ns_map = BTreeMap::new();
        let mut svc = BTreeMap::new();
        svc.insert("name".to_owned(), json!("api"));
        ns_map.insert("ns-1".to_owned(), vec![svc]);
        services.insert("staging".to_owned(), ns_map);
        let world = World {
            machines: vec![WorldMachine {
                name: "int-1".to_owned(),
                provider: "apple".to_owned(),
                state: "running".to_owned(),
            }],
            faults: vec![Fault {
                kind: FAULT_CANNOT_SAY.to_owned(),
                capability: sw_names::MACHINE_STOP_V1.to_owned(),
                ..Default::default()
            }],
            qa: Some(QaWorld {
                services,
                ..Default::default()
            }),
            ..Default::default()
        };
        let (cfg, hw) = world_files(&world).expect("world files");
        let cfg_v: Value = serde_json::from_str(&cfg).expect("cfg json");
        let hw_v: Value = serde_json::from_str(&hw).expect("hw json");
        assert_eq!(cfg_v["fleet"]["local_name"], "eval");
        assert_eq!(
            cfg_v["instances"][0]["configuration"]["cannot_say"]["action"],
            "stop"
        );
        assert_eq!(hw_v["without_vpn"], true);
        assert_eq!(hw_v["fake_as"], "apple");
        assert_eq!(hw_v["qa"]["status"]["services"][0]["namespace"], "ns-1");
    }
}
