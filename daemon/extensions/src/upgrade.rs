//! Durable hot-swap and rollback for extension bundles (`kernel.module.upgrade.v1`, Stage 3).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, json};
use sw_core::DaemonSlot;
use sw_kernel::describe::{Describe, Prerequisite};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, Effect, EffectCall, EffectError, EffectFuture,
    Execute, LeaseDecl, Mode, OperationId, Reason, Receipt, ResourceKind, SchemaDoc,
};

use crate::confine::Confine;
use crate::host::{self, Process};
use crate::installed::{self, Trust};
use crate::modules::{self, Behind, Modules, Offer, ProcessKey, Running};
use crate::provider::Providers;
use crate::scope::Ceilings;
use crate::upgrade_commit::{CommitContext, CommittedGeneration, commit_generation_transactional};
pub(crate) use crate::upgrade_stage::register_modules;
use crate::upgrade_stage::{
    StagingDir, drain_old, failed, lookup_modules, rolled_back_error, stage_rollback,
    submit_upgrade_start, verify_fetched_and_stage,
};
use crate::{ExtensionError, KillGroup, Now};

/// Capability name registered by the composition root for durable bundle upgrades/rollbacks.
pub const CAPABILITY: &str = sw_kernel::bundle::UPGRADE;

/// Subdirectory inside `<bundles>/<id>/` holding the previous generation for rollback.
pub const PREVIOUS_DIR: &str = ".previous";

pub const FETCH_FAILED: Reason = Reason::new("SW_MODULE_UPGRADE_FETCH_FAILED");
pub const DIGEST_MISMATCH: Reason = Reason::new("SW_MODULE_UPGRADE_DIGEST_MISMATCH");
pub const PROMOTION_REFUSED: Reason = Reason::new("SW_MODULE_UPGRADE_PROMOTION_REFUSED");
pub const ROLLED_BACK: Reason = Reason::new("SW_MODULE_UPGRADE_ROLLED_BACK");
pub const NO_PREVIOUS: Reason = Reason::new("SW_MODULE_UPGRADE_NO_PREVIOUS");
pub const DRAIN_TIMEOUT: Reason = Reason::new("SW_MODULE_UPGRADE_DRAIN_TIMEOUT");

const INPUT_SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"required":["bundle"],"properties":{"bundle":{"type":"string","pattern":"^[a-z][a-z0-9-]*$"},"action":{"type":"string","enum":["upgrade","rollback"],"default":"upgrade"},"registry":{"type":"string"},"reference":{"type":"string"},"version":{"type":"string"},"digest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"trust":{"type":"string","enum":["trusted","untrusted"]},"promote_authoritative":{"type":"boolean"},"drain_timeout_ms":{"type":"integer","minimum":0,"maximum":600000}}}"#;
const OUTPUT_SCHEMA: &str = r#"{"type":"object","required":["bundle","action","to_generation","version","trust","class","auto_promoted","previous_preserved","rolled_back","evidence"],"properties":{"bundle":{"type":"string"},"action":{"type":"string"},"from_generation":{"type":["string","null"]},"to_generation":{"type":"string"},"version":{"type":"string"},"trust":{"type":"string"},"class":{"type":"string"},"auto_promoted":{"type":"boolean"},"previous_preserved":{"type":"boolean"},"rolled_back":{"type":"boolean"},"evidence":{"type":"object"}}}"#;

/// Request passed to [`BundleFetcher::fetch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    pub context: ContextId,
    pub bundle: String,
    pub registry: Option<String>,
    pub reference: Option<String>,
    pub version: Option<String>,
    pub digest: Option<String>,
    pub platform: String,
}

/// Verified or raw bundle payload returned by [`BundleFetcher::fetch`].
#[derive(Debug, Clone)]
pub struct FetchedBundle {
    pub manifest_json: String,
    pub schemas_json: String,
    pub executable_name: String,
    pub executable_bytes: Vec<u8>,
    pub executable_sha256: String,
    pub bundle_sig: Option<String>,
    pub conformance_json: Option<String>,
    pub conformance_sig: Option<String>,
    pub signer: Option<String>,
    pub version: String,
    pub resolved_reference: Option<String>,
}

/// Fetch error distinguishing transport/resolution failures from digest mismatches.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("{0}")]
    FetchFailed(String),
    #[error("{0}")]
    DigestMismatch(String),
}

/// Transport-agnostic bundle artifact fetcher injected by `forged` or tests.
pub trait BundleFetcher: Send + Sync + std::fmt::Debug {
    fn fetch<'a>(
        &'a self,
        request: &'a FetchRequest,
    ) -> EffectFuture<'a, Result<FetchedBundle, FetchError>>;
}

/// Configuration for registering `kernel.module.upgrade.v1`.
#[derive(Clone)]
pub struct UpgradeSettings {
    pub bundles_dir: PathBuf,
    pub config_dir: PathBuf,
    pub work_dir: PathBuf,
    pub confine: Confine,
    pub ceilings: Ceilings,
    pub kill_group: KillGroup,
    pub now: Now,
    pub providers: Providers,
    pub daemon: DaemonSlot,
    pub desired_trust: BTreeMap<String, Trust>,
    pub probe_timeout: Duration,
    pub default_drain_timeout: Duration,
    pub fetcher: Arc<dyn BundleFetcher>,
    pub modules: Option<Arc<Modules>>,
}

impl std::fmt::Debug for UpgradeSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeSettings")
            .field("bundles_dir", &self.bundles_dir)
            .field("config_dir", &self.config_dir)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UpgradeAction {
    #[default]
    Upgrade,
    Rollback,
}

impl UpgradeAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Upgrade => "upgrade",
            Self::Rollback => "rollback",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpgradeArgs {
    pub(crate) bundle: String,
    #[serde(default)]
    action: UpgradeAction,
    #[serde(default)]
    registry: Option<String>,
    #[serde(default)]
    reference: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    pub(crate) digest: Option<String>,
    #[serde(default)]
    pub(crate) trust: Option<Trust>,
    #[serde(default)]
    pub(crate) promote_authoritative: Option<bool>,
    #[serde(default)]
    drain_timeout_ms: Option<u64>,
}

/// Builds the [`CapabilityDecl`] for `kernel.module.upgrade.v1` registered on `adapter`.
pub fn declaration(
    settings: UpgradeSettings,
    adapter: &str,
) -> Result<CapabilityDecl, ExtensionError> {
    let schema = |text: &str| {
        SchemaDoc::parse(text).map_err(|e| ExtensionError::Manifest {
            reason: "SW_MANIFEST_SCHEMA",
            message: format!("{CAPABILITY}: {e}"),
        })
    };
    let name = CapabilityName::new(CAPABILITY).map_err(|e| ExtensionError::Manifest {
        reason: "SW_MANIFEST_CAPABILITY_ID",
        message: e.to_string(),
    })?;
    let mut decl = CapabilityDecl::new(
        name,
        schema(INPUT_SCHEMA)?,
        schema(OUTPUT_SCHEMA)?,
        Effect::IdempotentWrite(Arc::new(UpgradeHandler { settings })),
        adapter,
    );
    decl.leases = vec![
        LeaseDecl::member(
            ResourceKind::Resource,
            Mode::ExclusiveWrite,
            "/bundle",
            SignedDuration::from_mins(10),
        )
        .naming("the upgraded bundle")
        .waiting(),
    ];
    decl.timeout = SignedDuration::from_mins(5);
    decl.publishes = vec!["modules".into(), "operation".into()];
    decl.describe = Describe {
        summary: "Upgrade or roll back an installed bundle generation with signature verification, conformance gating, in-flight drain, and health-probed hot-swap.".into(),
        use_when: Some("Never directly: invoked by sw provider update and Somewhere Doctor remediations to hot-swap or roll back a bundle generation safely.".into()),
        avoid_when: Some("When reading bundle state: read sw://views/modules instead.".into()),
        prerequisites: vec![Prerequisite {
            name: "bundle_registries configured in config.toml, or .previous/ backup for rollback".into(),
            detail: Some("sw provider update and kernel.module.upgrade.v1 verify signatures and conformance before swapping".into()),
        }],
        example: Some(json!({"bundle": "sw-doctor", "action": "upgrade"})),
        arguments: sw_kernel::describe::arguments(&[
            ("bundle", "Bundle ID to upgrade or roll back."),
            ("action", "upgrade (default) or rollback."),
            ("registry", "Optional named registry from config.toml bundle_registries."),
            ("reference", "Optional OCI/mirror/file reference overriding desired config."),
            ("version", "Optional target version."),
            ("digest", "Optional expected bundle_generation sha256:<64-hex>."),
            ("trust", "Optional expected trust tier; must match [bundles.<id>].trust in host config (omitted defaults to untrusted)."),
            ("promote_authoritative", "Request authoritative class promotion; refused unless trusted + signed + passing signed conformance."),
            ("drain_timeout_ms", "Maximum milliseconds to drain in-flight RPCs before aborting swap."),
        ]),
        cli: None,
    };
    Ok(decl)
}

#[derive(Debug)]
struct UpgradeHandler {
    settings: UpgradeSettings,
}

impl Execute for UpgradeHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let operation = call.attempt.operation;
        let context = call.context.clone();
        let args = serde_json::from_value::<UpgradeArgs>(call.arguments.clone());
        Box::pin(async move {
            let args =
                args.map_err(|e| failed(ROLLED_BACK, format!("invalid upgrade arguments: {e}")))?;
            run_upgrade(&self.settings, args, operation, &context).await
        })
    }
}

async fn run_upgrade(
    settings: &UpgradeSettings,
    args: UpgradeArgs,
    operation: OperationId,
    context: &ContextId,
) -> Result<Receipt, EffectError> {
    let modules = settings
        .modules
        .clone()
        .or_else(|| lookup_modules(&settings.bundles_dir, &settings.config_dir));
    let bundle_dir = settings.bundles_dir.join(&args.bundle);
    let previous_dir = bundle_dir.join(PREVIOUS_DIR);
    let (_bundle_lock, current_dir) = crate::bundle_lock::lock_and_check_current(&bundle_dir)
        .map_err(|msg| failed(ROLLED_BACK, msg))?;
    let from_dir = current_dir.as_deref().unwrap_or(&bundle_dir);
    let current_installed = current_dir.as_deref().and_then(|d| installed::read(d).ok());
    let from_generation = current_installed.as_ref().map(|i| i.generation.to_string());

    let work_root = modules
        .as_ref()
        .map_or_else(|| settings.work_dir.clone(), |m| m.work());
    let staging_guard =
        StagingDir(work_root.join(format!("staging-{}-{}", args.bundle, operation)));
    let staging = &staging_guard.0;

    let (staged_installed, auto_promoted, evidence) = match args.action {
        UpgradeAction::Upgrade => {
            let req = FetchRequest {
                context: context.clone(),
                bundle: args.bundle.clone(),
                registry: args.registry.clone(),
                reference: args.reference.clone(),
                version: args.version.clone(),
                digest: args.digest.clone(),
                platform: crate::manifest::platform(),
            };
            let fetched = settings.fetcher.fetch(&req).await.map_err(|e| match e {
                FetchError::FetchFailed(msg) => failed(FETCH_FAILED, msg),
                FetchError::DigestMismatch(msg) => failed(DIGEST_MISMATCH, msg),
            })?;
            verify_fetched_and_stage(
                settings,
                &args,
                &fetched,
                staging,
                from_dir,
                from_generation.as_deref(),
                operation,
            )?
        }
        UpgradeAction::Rollback => {
            stage_rollback(&previous_dir, staging, settings, &args.bundle, args.trust)?
        }
    };

    if let Some(modules) = &modules
        && let Err(err) = modules.validate_settings_for_in(&staged_installed.manifest, context)
    {
        return Err(failed(
            Reason::new("SW_CONFIG_VALIDATION_FAILED"),
            err.to_string(),
        ));
    }
    let is_provider_bundle = staged_installed.manifest.provider().is_some()
        || modules
            .as_ref()
            .is_some_and(|m| m.settings.providers.has_bundle(&args.bundle))
        || settings.providers.has_bundle(&args.bundle);
    let upgrade_guard = if is_provider_bundle && let Some(modules) = &modules {
        Some(modules.begin_provider_upgrade(&args.bundle)?)
    } else {
        None
    };
    if let Some(modules) = &modules {
        modules.guard_provider_upgrade(&args.bundle, &staged_installed, context)?;
    } else {
        crate::lifecycle_ext::check_provider_upgrade_compat(
            &settings.providers,
            &staged_installed,
            context,
        )?;
    }

    let to_generation = staged_installed.generation.to_string();
    let version = staged_installed.manifest.manifest.version.clone();
    let trust = staged_installed.trust;
    let drain_timeout = args
        .drain_timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(settings.default_drain_timeout);

    let target_key = ProcessKey::for_manifest(
        staged_installed.generation,
        &staged_installed.manifest,
        context,
        None,
    );
    let old_running: Option<(ProcessKey, Arc<Process>)> = modules.as_ref().and_then(|m| {
        let offered = m.offered_read();
        let running = m.running.lock().unwrap_or_else(PoisonError::into_inner);
        running.iter().find_map(|(key, r)| match r {
            Running::Process(p)
                if key.context == target_key.context
                    && key.authority == target_key.authority
                    && offered
                        .get(&key.digest)
                        .is_some_and(|o| o.manifest.id() == args.bundle) =>
            {
                Some((key.clone(), p.clone()))
            }
            _ => None,
        })
    });
    let session = modules
        .as_ref()
        .and_then(|m| m.settings.providers.session_in(&args.bundle, context))
        .or_else(|| settings.providers.session_in(&args.bundle, context));

    drain_old(
        session.as_ref(),
        old_running.as_ref().map(|(_, p)| p),
        drain_timeout,
    )
    .await?;

    let brokering = modules.as_ref().and_then(|m| m.settings.brokering.clone());
    let principal = if !staged_installed.manifest.manifest.destinations.is_empty() {
        let Some(m) = modules.as_ref() else {
            return Err(rolled_back_error(
                &args.bundle,
                from_generation.as_deref(),
                &to_generation,
                "broker_grant",
                "destinations require an active module host",
            ));
        };
        m.grant(&staged_installed, operation, &target_key)
            .await
            .map_err(|e| {
                rolled_back_error(
                    &args.bundle,
                    from_generation.as_deref(),
                    &to_generation,
                    "broker_grant",
                    &e.to_string(),
                )
            })?
    } else {
        None
    };
    let broker = brokering.as_deref().zip(principal.as_deref());
    let resolved_settings = modules
        .as_ref()
        .and_then(|m| m.settings_for(&args.bundle, context));
    let (candidate_proc, candidate_requests) = match host::spawn(
        &staged_installed,
        operation,
        &work_root,
        &settings.kill_group,
        broker,
        &settings.confine,
        resolved_settings.as_ref(),
    )
    .await
    {
        Ok(spawned) => spawned,
        Err(err) => {
            if let Some(principal) = principal.as_deref() {
                if let Some(m) = modules.as_ref() {
                    m.close_broker_if_unused(principal);
                } else if let Some((b, p)) = broker {
                    b.close(p);
                }
            }
            return Err(rolled_back_error(
                &args.bundle,
                from_generation.as_deref(),
                &to_generation,
                "spawn_and_probe",
                &err.to_string(),
            ));
        }
    };

    let prepared = if let Some(session) = &session {
        let end: Option<sw_bundle::remote::End> = candidate_proc.group().map(|group| {
            let kill = settings.kill_group.clone();
            Arc::new(move || kill(group)) as sw_bundle::remote::End
        });
        match session
            .prepare_swap(
                candidate_proc.conn.clone(),
                candidate_proc.limit.clone(),
                to_generation.clone(),
                end,
            )
            .await
        {
            Ok(prep) => Some(prep),
            Err(why) => {
                candidate_proc.stop(&settings.kill_group).await;
                if let Some((b, p)) = broker {
                    b.close(p);
                }
                return Err(rolled_back_error(
                    &args.bundle,
                    from_generation.as_deref(),
                    &to_generation,
                    "instance_configure_and_probe",
                    &why,
                ));
            }
        }
    } else {
        None
    };

    // Re-verify no sibling Context started while draining/spawning before committing disk or
    // session state.
    if is_provider_bundle
        && let Some(modules) = &modules
        && let Err(err) = modules.ensure_no_sibling_context_running(&args.bundle, context)
    {
        candidate_proc.stop(&settings.kill_group).await;
        if let Some(principal) = principal.as_deref() {
            modules.close_broker_if_unused(principal);
        }
        return Err(err);
    }

    let CommittedGeneration {
        previous_preserved,
        final_installed,
        final_class,
    } = commit_generation_transactional(CommitContext {
        settings,
        modules: modules.as_ref(),
        bundle: &args.bundle,
        action: args.action,
        bundle_dir: &bundle_dir,
        previous_dir: &previous_dir,
        current_dir: current_dir.as_deref(),
        current_installed: current_installed.as_ref(),
        staging,
        staged_installed: &staged_installed,
        from_generation: from_generation.as_deref(),
        to_generation: &to_generation,
        candidate_proc: &candidate_proc,
        principal: principal.as_deref(),
    })
    .await?;

    if let Some(modules) = &modules {
        let new_digest = final_installed.generation;
        let new_key = ProcessKey {
            digest: new_digest,
            context: target_key.context.clone(),
            authority: target_key.authority.clone(),
        };
        {
            let mut offered = modules
                .offered
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let mut running = modules
                .running
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            offered.insert(
                new_digest,
                Offer {
                    manifest: final_installed.manifest.clone(),
                    code: Behind::Installed(final_installed.clone()),
                },
            );
            running.insert(new_key.clone(), Running::Process(candidate_proc.clone()));
            if let Some((old_key, _)) = &old_running
                && old_key != &new_key
            {
                running.remove(old_key);
            }
            // Keep any old generation that still has a running sibling Context process OR whose
            // content-addressed directory still exists on disk so sibling Contexts keep serving.
            if let Some((old_key, _)) = &old_running
                && old_key.digest != new_digest
            {
                let old_still_running = running.keys().any(|k| k.digest == old_key.digest);
                if let Some(surviving) =
                    installed::find_generation_installed(&bundle_dir, &old_key.digest)
                {
                    offered.insert(
                        old_key.digest,
                        Offer {
                            manifest: surviving.manifest.clone(),
                            code: Behind::Installed(surviving),
                        },
                    );
                } else if !old_still_running
                    && !offered.get(&old_key.digest).is_some_and(|offer| {
                        matches!(
                            &offer.code,
                            Behind::Installed(prev)
                                if prev.dir != bundle_dir
                                    && std::fs::symlink_metadata(&prev.dir)
                                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                                    && prev.executable.is_file()
                        )
                    })
                {
                    offered.remove(&old_key.digest);
                }
            }
        }
        modules.set_active_generation(args.bundle.clone(), new_digest);
        modules.record_context_generation(&args.bundle, context, new_digest);
        let forbidden = sw_bundle::Forbidden {
            socket: Some(settings.confine.socket.clone()),
            state: Some(settings.confine.state.clone()),
        };
        modules
            .roles
            .refresh_bundle_in(&final_installed, &forbidden, context);
        modules
            .settings
            .providers
            .refresh_bundle(&final_installed, &forbidden);
        let role_arg = modules.roles.session_in(&args.bundle, context).map(|rs| {
            let ep = rs.attach_with_broker(
                candidate_proc.conn.clone(),
                candidate_proc.limit.clone(),
                to_generation.clone(),
                candidate_proc.group().map(|group| {
                    let kill = settings.kill_group.clone();
                    Arc::new(move || kill(group)) as sw_bundle::remote::End
                }),
                candidate_proc.broker_socket(),
            );
            (rs, ep)
        });
        let provider_arg = if let (Some(prep), Some(sess)) = (prepared, session) {
            let new_epoch = prep.epoch();
            let _old_epoch = sess.commit_swap(prep);
            Some((sess, new_epoch))
        } else {
            None
        };
        modules.spawn_task(modules::supervise(
            modules.me.clone(),
            candidate_proc,
            candidate_requests,
            new_key,
            args.bundle.clone(),
            provider_arg,
            role_arg,
        ));
        if let Some((_, old_proc)) = old_running {
            old_proc.stopping.store(true, Ordering::SeqCst);
            old_proc.stop(&settings.kill_group).await;
            if let Some(p) = &old_proc.principal {
                modules.close_broker_if_unused(p);
            }
        }
        drop(upgrade_guard);
        if let Some(daemon) = settings.daemon.get().or_else(|| modules.slot.get()) {
            submit_upgrade_start(daemon, &args.bundle, operation, &to_generation, context).await;
        }
    } else {
        drop(upgrade_guard);
        candidate_proc.stop(&settings.kill_group).await;
    }

    let mut output = Map::new();
    output.insert("bundle".into(), json!(args.bundle));
    output.insert("action".into(), json!(args.action.as_str()));
    output.insert("from_generation".into(), json!(from_generation));
    output.insert("to_generation".into(), json!(to_generation));
    output.insert("version".into(), json!(version));
    output.insert(
        "trust".into(),
        json!(match trust {
            Trust::Trusted => "trusted",
            Trust::Untrusted => "untrusted",
        }),
    );
    output.insert("class".into(), json!(final_class));
    output.insert("auto_promoted".into(), json!(auto_promoted));
    output.insert("previous_preserved".into(), json!(previous_preserved));
    output.insert(
        "rolled_back".into(),
        json!(args.action == UpgradeAction::Rollback),
    );
    output.insert("evidence".into(), evidence);

    Ok(Receipt {
        provider: "swd".into(),
        native: json!({"operation": operation.to_string()}),
        output,
        summary: format!(
            "{} {} to {version} ({to_generation}).",
            args.bundle,
            args.action.as_str()
        ),
        resource_generation: None,
    })
}
