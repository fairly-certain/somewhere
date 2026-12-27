//! Deterministic compiler from [`sw_config::ProjectManifest`] (`<repo>/somewhere.toml`) to
//! canonical [`SwPlanV1`] (`sw.plan.v1`) IR.
//!
//! Compiles `[workspace]` setup steps, topological `[services.<name>]` (`machine.service.ensure.v1`
//! and `machine.service.ready.v1` with `after` edges matching `needs` and `ensure -> ready`), and
//! digest-keyed `[requires]` trust metadata. Zero provider kind names appear here (Rule 14).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{Map, Value, json};
use sw_config::{
    ConfigError, ProjectManifest, ProjectService, ServiceReady, compute_project_trust_digest,
    topological_service_order,
};
use sw_kernel_types::ContextId;

use super::ir::{
    PLAN_SCHEMA_VERSION, PlanEffectClass, PlanMode, PlanStep, PlanTrust, PlanVpnRequirement,
    StepCleanup, SwPlanV1, requires_trust_approval, validate_plan,
};

/// Deterministically compiles a validated [`ProjectManifest`] into a [`SwPlanV1`] targeting
/// `target_machine` inside `context`.
pub fn compile_project_manifest_to_plan(
    manifest: &ProjectManifest,
    target_machine: &str,
    context: &ContextId,
) -> Result<SwPlanV1, ConfigError> {
    let project_root = manifest.effective_project_root();
    compile_project_manifest_to_plan_at(manifest, &project_root, target_machine, context, None)
}

/// Deterministically compiles a validated [`ProjectManifest`] with an explicit `project_root`
/// and optional `.env.ts` `blueprint_digest` into a [`SwPlanV1`] targeting `target_machine`
/// inside `context`.
pub fn compile_project_manifest_to_plan_at(
    manifest: &ProjectManifest,
    project_root: &str,
    target_machine: &str,
    context: &ContextId,
    blueprint_digest: Option<&str>,
) -> Result<SwPlanV1, ConfigError> {
    manifest.validate()?;
    let target = target_machine.trim();
    if target.is_empty() {
        return Err(ConfigError::validation(
            "target_machine must be non-empty when compiling a project manifest".into(),
        ));
    }

    let effective_requires = manifest.effective_requires();
    let trust = if requires_trust_approval(&effective_requires, blueprint_digest) {
        let req = effective_requires;
        let digest =
            compute_project_trust_digest(project_root, context.as_str(), &req, blueprint_digest)?;
        Some(PlanTrust {
            project_root: project_root.to_owned(),
            context: context.as_str().to_owned(),
            digest,
            destinations: req.destinations,
            secrets: req.secrets,
            vpn: req.vpn.as_ref().map(PlanVpnRequirement::from_config),
            network: req.network,
            providers: req.providers,
            bundles: req.bundles,
            blueprint_digest: blueprint_digest
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        })
    } else {
        None
    };

    let mut steps = Vec::new();
    let mut last_setup_step: Option<String> = None;

    for (idx, argv) in manifest.workspace.setup.iter().enumerate() {
        let step_id = format!("setup-{}", idx + 1);
        let mut args = Map::new();
        args.insert("machine".into(), json!(target));
        let final_argv = match manifest.workspace.workdir.as_deref() {
            Some(dir) if dir.starts_with('/') => {
                let mut wrapped = vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "cd \"$1\" && shift && exec \"$@\"".to_owned(),
                    "sw-setup".to_owned(),
                    dir.to_owned(),
                ];
                wrapped.extend(argv.iter().cloned());
                wrapped
            }
            Some(dir) => {
                args.insert("dir".into(), json!(dir));
                argv.clone()
            }
            None => argv.clone(),
        };
        args.insert("argv".into(), json!(final_argv));

        steps.push(PlanStep {
            id: step_id.clone(),
            capability: sw_names::MACHINE_EXEC_V1.to_owned(),
            effect_class: PlanEffectClass::NonReplayable,
            after: last_setup_step.into_iter().collect(),
            arguments: Value::Object(args),
            bindings: None,
            cleanup: None,
        });
        last_setup_step = Some(step_id);
    }

    let topo = topological_service_order(&manifest.services)?;
    let mut service_ready_gate: BTreeMap<String, String> = BTreeMap::new();

    for name in &topo {
        let Some(svc) = manifest.services.get(name) else {
            continue;
        };
        let ensure_id = format!("svc-{name}-ensure");
        let mut after: Vec<String> = Vec::new();
        if svc.needs.is_empty() {
            if let Some(setup_id) = &last_setup_step {
                after.push(setup_id.clone());
            }
        } else {
            let mut dep_ids = BTreeSet::new();
            for dep in &svc.needs {
                if let Some(gate_id) = service_ready_gate.get(dep) {
                    dep_ids.insert(gate_id.clone());
                }
            }
            after.extend(dep_ids);
        }

        let merged_env = merged_service_env(&manifest.workspace.env, &svc.env);
        let cwd = svc.cwd.as_deref().or(manifest.workspace.workdir.as_deref());
        let argv = service_argv(svc);
        let ready_argv = match &svc.ready {
            Some(ready) => Some(ready_probe_argv(ready, svc.ports.first().copied())?),
            None => None,
        };

        let mut ensure_args = Map::new();
        ensure_args.insert("machine".into(), json!(target));
        ensure_args.insert("slot".into(), json!(name));
        ensure_args.insert("argv".into(), json!(argv));
        if let Some(dir) = cwd {
            ensure_args.insert("cwd".into(), json!(dir));
        }
        if !merged_env.is_empty() {
            ensure_args.insert("env".into(), json!(merged_env));
        }
        if let Some(&port) = svc.ports.first() {
            ensure_args.insert("port".into(), json!(port));
        }
        if let Some(mem_mib) = svc.memory_ceiling_mib {
            ensure_args.insert(
                "memory_max_bytes".into(),
                json!(mem_mib.saturating_mul(1024 * 1024)),
            );
        }
        if let Some(probe) = &ready_argv {
            ensure_args.insert("ready_argv".into(), json!(probe));
        }

        steps.push(PlanStep {
            id: ensure_id.clone(),
            capability: sw_names::MACHINE_SERVICE_ENSURE_V1.to_owned(),
            effect_class: PlanEffectClass::ReconcilableWrite,
            after,
            arguments: Value::Object(ensure_args),
            bindings: None,
            cleanup: Some(StepCleanup {
                capability: sw_names::MACHINE_SERVICE_STOP_V1.to_owned(),
                effect_class: Some(PlanEffectClass::ReconcilableWrite),
                arguments: json!({
                    "machine": target,
                    "slot": name,
                }),
            }),
        });

        if let Some(ready) = &svc.ready {
            let ready_id = format!("svc-{name}-ready");
            let probe = ready_argv.unwrap_or_default();
            let mut ready_args = Map::new();
            ready_args.insert("machine".into(), json!(target));
            ready_args.insert("slot".into(), json!(name));
            ready_args.insert("argv".into(), json!(probe));
            if let Some(timeout) = ready.timeout_seconds {
                ready_args.insert("timeout_seconds".into(), json!(timeout));
            }
            steps.push(PlanStep {
                id: ready_id.clone(),
                capability: sw_names::MACHINE_SERVICE_READY_V1.to_owned(),
                effect_class: PlanEffectClass::RepeatableRead,
                after: vec![ensure_id],
                arguments: Value::Object(ready_args),
                bindings: None,
                cleanup: None,
            });
            service_ready_gate.insert(name.clone(), ready_id);
        } else {
            service_ready_gate.insert(name.clone(), ensure_id);
        }
    }

    let explicit_root = Some(Path::new(project_root)).filter(|p| !p.as_os_str().is_empty());
    let plan_slug = manifest.plan_slug_with_root(explicit_root);
    let default_consumer = manifest
        .workspace
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| plan_slug.clone());
    for (name, binding) in &manifest.bindings {
        let mut after = Vec::new();
        if let Some(gate_id) = service_ready_gate.get(&binding.service) {
            after.push(gate_id.clone());
        } else if let Some(setup_id) = &last_setup_step {
            after.push(setup_id.clone());
        }
        let consumer_scope = binding
            .consumer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_consumer.as_str());
        let mode = binding.mode.as_deref().unwrap_or("follow");
        let mut bind_args = Map::new();
        bind_args.insert("machine".into(), json!(binding.machine));
        bind_args.insert("service".into(), json!(binding.service));
        bind_args.insert("consumer_scope".into(), json!(consumer_scope));
        bind_args.insert("mode".into(), json!(mode));
        bind_args.insert("tap".into(), json!(binding.tap));
        if let Some(port) = binding.port {
            bind_args.insert("port".into(), json!(port));
        }
        if let Some(listen_port) = binding.listen_port {
            bind_args.insert("listen_port".into(), json!(listen_port));
        }
        if let Some(fixture_ref) = &binding.fixture_ref {
            bind_args.insert("fixture_ref".into(), json!(fixture_ref));
        }
        if let Some(ttl_seconds) = binding.ttl_seconds {
            bind_args.insert("ttl_seconds".into(), json!(ttl_seconds));
        }
        steps.push(PlanStep {
            id: format!("bind-{name}"),
            capability: sw_names::INGRESS_BIND_V1.to_owned(),
            effect_class: PlanEffectClass::IdempotentWrite,
            after,
            arguments: Value::Object(bind_args),
            bindings: None,
            cleanup: None,
        });
    }

    let plan = SwPlanV1 {
        version: PLAN_SCHEMA_VERSION.to_owned(),
        plan_id: format!("project:{plan_slug}"),
        mode: Some(PlanMode::Apply),
        trust,
        steps,
    };
    validate_plan(plan.clone())
        .map_err(|e| ConfigError::validation(format!("compiled sw.plan.v1 invalid: {e}")))?;
    Ok(plan)
}

fn merged_service_env(
    workspace_env: &BTreeMap<String, String>,
    service_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = workspace_env.clone();
    for (k, v) in service_env {
        out.insert(k.clone(), v.clone());
    }
    out
}

fn service_argv(svc: &ProjectService) -> Vec<String> {
    if !svc.cmd.is_empty() {
        return svc.cmd.clone();
    }
    match svc.uses.as_deref() {
        Some(preset) => vec!["sw-preset".to_owned(), preset.to_owned()],
        None => Vec::new(),
    }
}

fn ready_probe_argv(ready: &ServiceReady, port: Option<u16>) -> Result<Vec<String>, ConfigError> {
    if !ready.cmd.is_empty() {
        return Ok(ready.cmd.clone());
    }
    let Some(http) = ready.http.as_deref() else {
        return Err(ConfigError::validation(
            "service ready probe must declare http or cmd".into(),
        ));
    };
    let url = if http.starts_with('/') {
        let p = port.ok_or_else(|| {
            ConfigError::validation(format!(
                "service ready.http relative path {http:?} requires a declared service port"
            ))
        })?;
        format!("http://127.0.0.1:{p}{http}")
    } else {
        http.to_owned()
    };
    Ok(vec![
        "curl".to_owned(),
        "-fsS".to_owned(),
        "--max-time".to_owned(),
        "5".to_owned(),
        url,
    ])
}
