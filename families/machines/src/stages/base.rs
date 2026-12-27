//! `Stage::Base`:
//! - `SingleScript` (decision 7): delegates to the host runtime's base-construction binary
//!   (`sw-machined host runtime refresh-application-base`).
//! - `PhasedSeed`: allocates a disposable maintenance machine from the seed disk, runs the
//!   provisioning stages on `master` without agent credentials, strips temporary credentials,
//!   seals and stops the maintenance machine, and deletes it on exit.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, AllocationRequest, LifecycleAction, OperationContext, ProcessRequest, ProviderError,
    ProviderRefusal, Spec, TransitionRequest, reason,
};

use crate::provisioning::Verbs;
use crate::stages::companion::run_companion;
use crate::stages::credentials::run_credentials;
use crate::stages::guest_io;
use crate::stages::profile::{GuestProfile, ProvisionFlow};
use crate::stages::repositories::run_repositories;
use crate::stages::services::{provision_environment, run_build, run_stack};
use crate::stages::{LifecycleKind, LifecycleRequest, Stage, StageReport};

const BASE_TIMEOUT: SignedDuration = SignedDuration::from_mins(180);

/// Runs `Stage::Base`.
pub(crate) async fn run_base(
    verbs: &Verbs,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    match profile.flow {
        ProvisionFlow::SingleScript => run_single_script_base(profile, op, request).await,
        ProvisionFlow::PhasedSeed => run_phased_seed_base(verbs, profile, op, request).await,
    }
}

async fn run_single_script_base(
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    if request.offline || request.seed.is_some() {
        return Err(ProviderRefusal::new(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            "application bases use frozen GitLab defaults; seed and offline cannot prepare a reusable base",
        )
        .action(Action::named(Stage::Base.capability()))
        .resource(request.machine.as_str())
        .into());
    }
    let (Some(program), Some(process)) = (&profile.base_refresh_program, &profile.process) else {
        return Err(ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            "no base refresh runtime program is configured for this instance",
        )
        .action(Action::named(Stage::Base.capability()))
        .resource(request.machine.as_str())
        .into());
    };
    let mut args: Vec<String> = Vec::new();
    if let Some(cfg) = &profile.config_path {
        args.push("--config".into());
        args.push(cfg.display().to_string());
    }
    args.extend([
        "host".into(),
        "runtime".into(),
        "refresh-application-base".into(),
        "-o".into(),
        "json".into(),
    ]);
    if request.refresh_db {
        args.push("--refresh-db".into());
    }
    if request.resume {
        args.push("--resume".into());
    }
    let timeout = op
        .deadline
        .map(|d| d.duration_since(profile.clock.now()))
        .filter(|span| span.is_positive())
        .unwrap_or(BASE_TIMEOUT);
    let out = process
        .run(ProcessRequest {
            program: program.clone(),
            args,
            stdin: None,
            timeout,
            output_cap: guest_io::STAGE_OUTPUT_CAP,
        })
        .await
        .map_err(|e| ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("application base refresh failed: {e}"),
        })?;
    if out.status != 0 {
        let tail = guest_io::last_output_lines(&out.stdout, &out.stderr, 30);
        return Err(ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("application base refresh exited {}:\n{tail}", out.status),
        });
    }
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    result.insert("branch".into(), json!("master"));
    result.insert("provisioned".into(), json!(true));
    result.insert("provenance".into(), json!("published"));
    if let Ok(parsed) = serde_json::from_slice::<Value>(&out.stdout) {
        if let Some(pub_id) = parsed.get("publication_id").and_then(Value::as_str) {
            result.insert("snapshot".into(), json!(pub_id));
        }
        if let Some(outcome) = parsed.get("outcome").and_then(Value::as_str)
            && outcome == "unchanged"
        {
            result.insert("action".into(), json!("unchanged"));
        }
        result.insert("base_refresh".into(), parsed);
    }
    Ok(StageReport {
        stage: Stage::Base,
        ran: true,
        result,
    })
}

async fn run_phased_seed_base(
    verbs: &Verbs,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    if request.refresh_db {
        return Err(ProviderRefusal::new(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            "seed-based bases copy the local database from their seed; refresh_db is not supported",
        )
        .action(Action::named(Stage::Base.capability()))
        .resource(request.machine.as_str())
        .into());
    }
    let (Some(allocator), Some(executor)) = (&verbs.allocator, &verbs.executor) else {
        return Err(ProviderRefusal::new(
            reason::SW_PROVIDER_CONFIGURATION,
            "seed base refresh requires allocator and executor verbs on the instance",
        )
        .action(Action::named(Stage::Base.capability()))
        .resource(request.machine.as_str())
        .into());
    };
    let seed_name = if request.machine == "base" {
        "base"
    } else {
        request.machine.as_str()
    };
    let nonce = &op.key.as_str()[..12];
    let maintenance = format!("sw-seed-{nonce}");
    let create_req = AllocationRequest::Create {
        name: Some(maintenance.clone()),
        spec: Spec {
            source: Some(seed_name.to_owned()),
            memory_mib: request.memory_mib.and_then(|m| u32::try_from(m).ok()),
            ..Spec::default()
        },
        purpose: Some("seed-refresh".into()),
        metadata: Default::default(),
        ttl_seconds: None,
        reap_action: None,
        lease_until: None,
    };
    let plan = allocator.plan(create_req)?;
    let allocated = allocator.apply(op, plan).await?;
    let outcome =
        run_maintenance_flow(verbs, executor.as_ref(), profile, op, &maintenance, request).await;
    // Always stop and delete the disposable maintenance machine, even if provisioning failed.
    let _ = verbs
        .lifecycle
        .transition(
            op,
            TransitionRequest {
                resource: maintenance.clone(),
                action: LifecycleAction::Stop,
                generation: None,
                force: false,
            },
        )
        .await;
    if let Ok(Some(current)) = verbs.listed(&maintenance).await
        && let Ok(del_plan) = allocator.plan(AllocationRequest::Delete {
            id: current.id,
            generation: current.generation,
        })
    {
        let _ = allocator.apply(op, del_plan).await;
    } else if let Ok(del_plan) = allocator.plan(AllocationRequest::Delete {
        id: allocated.resource.id,
        generation: allocated.resource.generation,
    }) {
        let _ = allocator.apply(op, del_plan).await;
    }
    outcome
}

async fn run_maintenance_flow(
    verbs: &Verbs,
    executor: &dyn sw_compute::Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    maintenance: &str,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    let started = verbs
        .lifecycle
        .transition(
            op,
            TransitionRequest {
                resource: maintenance.to_owned(),
                action: LifecycleAction::Start,
                generation: None,
                force: false,
            },
        )
        .await?;
    let maint_req = LifecycleRequest {
        operation: LifecycleKind::Provision,
        machine: maintenance.to_owned(),
        branch: Some("master".into()),
        from: None,
        seed: None,
        resource_profile: None,
        memory_mib: request.memory_mib,
        offline: request.offline,
        no_credentials: false,
        no_agent_credentials: true,
        refresh_db: false,
        resume: false,
        repair: false,
        lease_until: None,
        ttl_seconds: None,
        ttl_mode: None,
        reap_action: None,
        metadata: Default::default(),
    };
    run_credentials(executor, profile, op, &maint_req).await?;
    let comp = run_companion(
        executor,
        profile,
        op,
        &maint_req,
        &started.resource.platform.arch,
    )
    .await?;
    let repos = run_repositories(executor, profile, op, &maint_req).await?;
    run_build(executor, profile, op, &maint_req).await?;
    run_stack(executor, profile, op, &maint_req).await?;
    // Remove temporary credentials before sealing the base disk.
    let guest_home = profile.guest_home();
    let rm_args = vec![
        "rm".into(),
        "-f".into(),
        "--".into(),
        format!("{guest_home}/.config/somewhere/secrets.env"),
        format!("{guest_home}/.config/somewhere/.env"),
        format!("{guest_home}/.ssh/id_ed25519"),
        format!("{guest_home}/.ssh/id_ed25519.pub"),
        format!("{guest_home}/.ssh/authorized_keys"),
        format!("{guest_home}/.config/somewhere/agent-tokens.env"),
    ];
    guest_io::run_checked(
        executor,
        op,
        maintenance,
        rm_args,
        BTreeMap::new(),
        None,
        false,
        SignedDuration::from_secs(30),
        "remove temporary credentials from maintenance machine",
    )
    .await?;
    let seal_script = format!("{}/guest/provision-apple.sh", profile.guest_bundle_dir());
    let env = provision_environment(profile, &maint_req, "");
    guest_io::run_checked(
        executor,
        op,
        maintenance,
        vec!["bash".into(), seal_script, "seal".into(), String::new()],
        env,
        None,
        false,
        SignedDuration::from_mins(10),
        "seal maintenance machine",
    )
    .await?;
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    result.insert("branch".into(), json!("master"));
    result.insert("provisioned".into(), json!(true));
    if let Some(c) = comp.result.get("companion") {
        result.insert("companion".into(), c.clone());
    }
    if let Some(r) = repos.result.get("repositories") {
        result.insert("repositories".into(), r.clone());
    }
    Ok(StageReport {
        stage: Stage::Base,
        ran: true,
        result,
    })
}
