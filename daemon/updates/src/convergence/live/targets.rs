//! Bundle and sandbox steps.
//!
//! - A bundle upgrades here through `kernel.module.upgrade.v1`, or is synced on the peer
//!   `target_host` names through `bundle.sync.v1`. Its `digest` is the bundle's own expected
//!   generation, given only by a standalone `bundle.sync.v1`: a fleet run never forwards the
//!   host release's manifest digest as one.
//! - A sandbox upgrades through `guest.upgrade.v1` with this host's staged release, built for
//!   the sandbox's own platform and signed for the run's channel. The one `machines` row that
//!   names it in the caller's Context gives both its owner and its platform: a sandbox another
//!   daemon owns, or one whose platform is unknown, is refused before any binary is read. This
//!   host never sends its own filesystem path or architecture to another host, whose own
//!   convergence stages and upgrades its guests.

use serde_json::{Map, Value, json};

use super::journal::{Applied, Change};
use super::sandbox_discovery::split_qualified_sandbox;
use super::{LiveConvergenceExecutor, Route, releases};
use crate::convergence::sleeping_sweep::{
    ReleaseSweepMeta, SandboxState, classify_sandbox_power, sandbox_guest_protocol,
};
use crate::convergence::{StepContext, TargetOutcome, reason};

/// The journal and route name of a bundle, apart from any host of the same name.
pub(super) fn bundle_key(bundle: &str) -> String {
    format!("bundle:{bundle}")
}

/// The guest platforms a staged release carries an agent for.
const GUEST_PLATFORMS: &[&str] = &["linux-amd64", "linux-arm64"];

/// What a bundle step syncs: the bundle, its version, its own expected generation, the
/// caller's required trust tier, the peer it syncs on, and whether it only checks.
#[derive(Debug, Clone, Copy)]
pub(super) struct BundleStep<'a> {
    pub(super) bundle: &'a str,
    pub(super) version: Option<&'a str>,
    pub(super) digest: Option<&'a str>,
    pub(super) trust: Option<&'a str>,
    pub(super) target_host: Option<&'a str>,
    pub(super) dry_run: bool,
}

impl LiveConvergenceExecutor {
    pub(super) async fn sync_bundle_step(
        &self,
        ctx: &StepContext,
        step: BundleStep<'_>,
    ) -> TargetOutcome {
        let BundleStep {
            bundle,
            version,
            digest,
            trust,
            target_host,
            dry_run,
        } = step;
        let label = version.unwrap_or("latest");
        let route = match target_host.map(str::trim).filter(|h| !h.is_empty()) {
            None => Route::Local,
            Some(host) => match self.route(host).await {
                Some(route) => route,
                None => return Self::unknown_target("bundle target host", host),
            },
        };
        let mut args = Map::new();
        args.insert("bundle".into(), json!(bundle));
        if let Some(v) = version {
            args.insert("version".into(), json!(v));
        }
        if let Some(d) = digest {
            args.insert("digest".into(), json!(d));
        }
        // The capability that applies the bundle checks the requested tier against the
        // host's configured one and refuses a conflict (`kernel.module.upgrade.v1`).
        if let Some(t) = trust {
            args.insert("trust".into(), json!(t));
        }
        if let Route::Peer { .. } = route {
            if dry_run {
                args.insert("dry_run".into(), json!(true));
            }
            let sync = sw_names::BUNDLE_SYNC_V1;
            return self
                .carry(ctx, &route, sync, Value::Object(args), bundle, label)
                .await;
        }
        let upgrade = sw_names::KERNEL_MODULE_UPGRADE_V1;
        if !self.dispatch.has_capability(upgrade) {
            return TargetOutcome::Failed {
                reason: reason::SW_CONVERGE_UNSUPPORTED,
                message: format!("{upgrade} is not registered on this daemon"),
            };
        }
        if dry_run {
            // kernel.module.upgrade.v1 has no dry run: the check is that it can run here.
            return TargetOutcome::Succeeded {
                detail: json!({
                    "bundle": bundle,
                    "version": version,
                    "digest": digest,
                    "trust_requested": trust,
                    "route": Route::Local.as_json(),
                    "dry_run": true,
                    "capability": upgrade,
                }),
            };
        }
        args.insert("action".into(), json!("upgrade"));
        let outcome = self
            .carry(
                ctx,
                &Route::Local,
                upgrade,
                Value::Object(args),
                bundle,
                label,
            )
            .await;
        let TargetOutcome::Succeeded { detail } = outcome else {
            return outcome;
        };
        let output = detail.get("output").cloned().unwrap_or(Value::Null);
        let text = |k: &str| output.get(k).and_then(Value::as_str).map(str::to_owned);
        let applied = Applied {
            run: ctx.run.clone(),
            wave: ctx.wave.clone(),
            target: bundle_key(bundle),
            change: Change::Bundle,
            before_version: None,
            before_digest: text("from_generation"),
            after_version: text("version").unwrap_or_else(|| label.to_owned()),
            after_digest: text("to_generation"),
            applied_at: self.clock.now(),
            failed_compensation: None,
        };
        if let Err(e) = self.journal.record(applied) {
            return TargetOutcome::Failed {
                reason: reason::SW_CONVERGE_STATE_UNWRITTEN,
                message: format!(
                    "bundle {bundle} upgraded, but its rollback record was not written ({e}); roll it back by hand if the run halts"
                ),
            };
        }
        TargetOutcome::Succeeded { detail }
    }

    /// The one `machines` row that names `sandbox` in the caller's Context, read from that
    /// Context's fold (a row that labels another Context is never taken): its machine name,
    /// resource ID or key exactly, or a bare name that one `<provider>/<name>` ends with. Its
    /// owner and its guest platform are read from that same row. A missing or ambiguous match,
    /// a row another daemon owns, or a platform no release carries a guest agent for is
    /// refused here, before any release or binary is read; a missing platform is never taken
    /// to be this host's.
    /// Resolves a single `machines` row matching `sandbox` in `ctx.context`.
    pub(super) async fn resolve_sandbox(
        &self,
        ctx: &StepContext,
        sandbox: &str,
        allow_peer: bool,
    ) -> Result<Sandbox, TargetOutcome> {
        self.resolve_sandbox_filtered(ctx, sandbox, None, allow_peer)
            .await
    }

    async fn resolve_sandbox_filtered(
        &self,
        ctx: &StepContext,
        sandbox: &str,
        instance_filter: Option<&str>,
        allow_peer: bool,
    ) -> Result<Sandbox, TargetOutcome> {
        let refuse = |message: String| TargetOutcome::Failed {
            reason: reason::SW_CONVERGE_TARGET_UNSUPPORTED,
            message,
        };
        let context = ctx.context.as_str();
        let rows = self
            .dispatch
            .view_rows("machines", &ctx.context)
            .await
            .map_err(|e| refuse(format!("{e}; sandbox {sandbox} cannot be resolved")))?;
        let (qualified_inst, target_name) = split_qualified_sandbox(sandbox);
        let effective_inst = instance_filter.or(qualified_inst);
        let text = |row: &Value, k: &str| row.get(k).and_then(Value::as_str).map(str::to_owned);
        let bare = !target_name.contains('/');
        let named: Vec<&Value> = rows
            .iter()
            .filter(|row| text(row, "context").is_none_or(|c| c == context))
            .filter(|row| {
                effective_inst
                    .is_none_or(|inst| text(row, "provider_instance").as_deref() == Some(inst))
            })
            .filter(|row| {
                let machine = text(row, "machine");
                machine.as_deref() == Some(target_name)
                    || text(row, "key").as_deref() == Some(target_name)
                    || row.pointer("/resource/id").and_then(Value::as_str) == Some(target_name)
                    || (bare
                        && machine
                            .as_deref()
                            .is_some_and(|m| m.ends_with(&format!("/{target_name}"))))
            })
            .collect();
        let row = match named.as_slice() {
            [] => {
                return Err(refuse(format!(
                    "no machine named {sandbox} in Context {context}; read sw://views/machines and name it as provider/name"
                )));
            }
            [row] => *row,
            many => {
                let names: Vec<String> = many.iter().filter_map(|r| text(r, "machine")).collect();
                return Err(refuse(format!(
                    "{sandbox} names {} machines in Context {context} ({}); name one as provider/name",
                    many.len(),
                    names.join(", ")
                )));
            }
        };
        let machine = text(row, "machine").unwrap_or_else(|| sandbox.to_owned());
        let owner = text(row, "owner");
        let route = if let Some(owner_id) = owner.as_deref()
            && self.dispatch.local_daemon().as_deref() != Some(owner_id)
        {
            if !allow_peer {
                return Err(refuse(format!(
                    "sandbox {machine} is owned by peer {owner_id}: this host never sends its own guest agent path or architecture to another host; converge {owner_id}'s host and upgrade the sandbox there"
                )));
            }
            match self.route(owner_id).await {
                Some(r) => r,
                None => {
                    return Err(TargetOutcome::DeferredOffline {
                        reason: format!("peer {owner_id} owning sandbox {machine} is unreachable"),
                    });
                }
            }
        } else {
            Route::Local
        };
        let instance = text(row, "provider_instance").filter(|i| !i.is_empty());
        let platform = text(row, "platform").filter(|p| !p.is_empty() && p != "unknown");
        Ok(Sandbox {
            machine,
            instance,
            platform,
            owner,
            route,
            raw_row: row.clone(),
        })
    }

    async fn sandbox_row(
        &self,
        ctx: &StepContext,
        sandbox: &str,
        instance_filter: Option<&str>,
    ) -> Result<Sandbox, TargetOutcome> {
        let refuse = |message: String| TargetOutcome::Failed {
            reason: reason::SW_CONVERGE_TARGET_UNSUPPORTED,
            message,
        };
        let sb = self
            .resolve_sandbox_filtered(ctx, sandbox, instance_filter, false)
            .await?;
        match sb.platform.as_deref() {
            Some(p) if GUEST_PLATFORMS.contains(&p) => Ok(sb),
            Some(p) => Err(refuse(format!(
                "sandbox {} runs {p}, for which no release carries a guest agent",
                sb.machine
            ))),
            None => Err(refuse(format!(
                "the machines View names no platform for sandbox {}, so its guest agent cannot be chosen; refresh it with machine.refresh.v1",
                sb.machine
            ))),
        }
    }

    /// Finds the unique `machines` View row matching `sandbox` in `ctx.context`, or `Ok(None)`
    /// if missing/ambiguous. Supports `<provider_instance>::<machine>` qualification.
    pub(super) async fn find_sandbox_row(
        &self,
        ctx: &StepContext,
        sandbox: &str,
    ) -> Result<Option<Value>, String> {
        let (inst, name) = split_qualified_sandbox(sandbox);
        self.find_sandbox_row_exact(ctx, inst, name).await
    }

    /// Finds the unique `machines` View row matching `(instance, machine)` in `ctx.context`.
    pub(super) async fn find_sandbox_row_exact(
        &self,
        ctx: &StepContext,
        instance_filter: Option<&str>,
        sandbox: &str,
    ) -> Result<Option<Value>, String> {
        let context = ctx.context.as_str();
        let rows = self.dispatch.view_rows("machines", &ctx.context).await?;
        let text = |row: &Value, k: &str| row.get(k).and_then(Value::as_str).map(str::to_owned);
        let bare = !sandbox.contains('/');
        let named: Vec<Value> = rows
            .into_iter()
            .filter(|row| text(row, "context").is_none_or(|c| c == context))
            .filter(|row| {
                instance_filter
                    .is_none_or(|inst| text(row, "provider_instance").as_deref() == Some(inst))
            })
            .filter(|row| {
                let machine = text(row, "machine");
                machine.as_deref() == Some(sandbox)
                    || text(row, "key").as_deref() == Some(sandbox)
                    || row.pointer("/resource/id").and_then(Value::as_str) == Some(sandbox)
                    || (bare
                        && machine
                            .as_deref()
                            .is_some_and(|m| m.ends_with(&format!("/{sandbox}"))))
            })
            .collect();
        match named.as_slice() {
            [] => Ok(None),
            [row] => Ok(Some(row.clone())),
            _ => Ok(None),
        }
    }

    pub(super) async fn sandbox_state_step(
        &self,
        ctx: &StepContext,
        sandbox: &str,
    ) -> SandboxState {
        let Ok(Some(row)) = self.find_sandbox_row(ctx, sandbox).await else {
            return SandboxState::default();
        };
        SandboxState {
            power: classify_sandbox_power(&row),
            guest_control_protocol: sandbox_guest_protocol(&row),
        }
    }

    pub(super) async fn release_sweep_meta_step(
        &self,
        ctx: &StepContext,
        version: &str,
        pinned: Option<&str>,
    ) -> Result<ReleaseSweepMeta, String> {
        let channel = match self.channel_for(ctx) {
            Ok(c) => c,
            Err(TargetOutcome::Failed { message, .. }) => return Err(message),
            Err(other) => return Err(format!("{other:?}")),
        };
        let mut errors = Vec::new();
        for platform in GUEST_PLATFORMS {
            match self
                .releases
                .artifacts(version, platform, pinned, channel.as_deref())
            {
                Ok(artifacts) => {
                    return ReleaseSweepMeta::try_from_manifest_json(&artifacts.manifest_json)
                        .map_err(|e| {
                            format!("release {version} ({platform}) manifest invalid: {e}")
                        });
                }
                Err(why) => errors.push(format!("{platform}: {why}")),
            }
        }
        Err(format!(
            "release {version} manifest is missing or unverified for sleeping VM sweep ({}); stage it before running Wave 3",
            errors.join("; ")
        ))
    }

    pub(super) async fn upgrade_sandbox_step(
        &self,
        ctx: &StepContext,
        sandbox: &str,
        version: &str,
        pinned: Option<&str>,
    ) -> TargetOutcome {
        self.upgrade_sandbox_with_instance(ctx, sandbox, None, version, pinned)
            .await
    }

    pub(super) async fn upgrade_sandbox_with_instance(
        &self,
        ctx: &StepContext,
        sandbox: &str,
        instance_filter: Option<&str>,
        version: &str,
        pinned: Option<&str>,
    ) -> TargetOutcome {
        let guest = sw_names::GUEST_UPGRADE_V1;
        let Sandbox {
            machine,
            instance,
            platform,
            ..
        } = match self.sandbox_row(ctx, sandbox, instance_filter).await {
            Ok(row) => row,
            Err(refused) => return refused,
        };
        let platform = platform.unwrap_or_default();
        // The release's signed channel must be the one the run follows.
        let channel = match self.channel_for(ctx) {
            Ok(c) => c,
            Err(refused) => return refused,
        };
        let artifacts = match self.releases.artifacts(
            version,
            &platform,
            pinned,
            channel.as_deref(),
        ) {
            Ok(a) => a,
            Err(why) if pinned.is_some() && why.contains("pinned manifest digest") => {
                return TargetOutcome::Failed {
                    reason: reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
                    message: why,
                };
            }
            Err(why) if why.contains(releases::CHANNEL_MISMATCH) => {
                return TargetOutcome::Failed {
                    reason: reason::SW_HOST_UPGRADE_CHANNEL_MISMATCH,
                    message: why,
                };
            }
            Err(why) => {
                return TargetOutcome::Failed {
                    reason: reason::SW_CONVERGE_RELEASE_MISSING,
                    message: format!(
                        "release {version} for {platform} is not staged on this host ({why}); stage it with sw update --stage-only --version {version}"
                    ),
                };
            }
        };
        if let Some(want) = channel.as_deref()
            && artifacts.channel.as_deref() != Some(want)
        {
            return TargetOutcome::Failed {
                reason: reason::SW_HOST_UPGRADE_CHANNEL_MISMATCH,
                message: format!(
                    "release {version} is signed for the {:?} channel, not the requested {want}; nothing was sent to {machine}",
                    artifacts.channel
                ),
            };
        }
        let mut args = json!({
            "machine": machine,
            "target_version": version,
            "manifest_json": artifacts.manifest_json,
            "manifest_sig": artifacts.manifest_sig,
            "binary": artifacts.guest_binary.display().to_string(),
        });
        if let Some(instance) = &instance {
            args["instance"] = json!(instance);
        }
        let key_target = super::sandbox_wake::sandbox_key_target(instance.as_deref(), &machine);
        let outcome = self
            .carry(ctx, &Route::Local, guest, args, &key_target, version)
            .await;
        match outcome {
            TargetOutcome::Succeeded { mut detail } => {
                if let Some(map) = detail.as_object_mut() {
                    map.insert("manifest_digest".into(), json!(artifacts.manifest_digest));
                    map.insert("platform".into(), json!(artifacts.platform));
                    map.insert("channel".into(), json!(artifacts.channel));
                }
                TargetOutcome::Succeeded { detail }
            }
            other => other,
        }
    }
}

/// The sandbox a `machines` row names, its provider instance, guest platform, owner, and route.
pub(super) struct Sandbox {
    pub(super) machine: String,
    pub(super) instance: Option<String>,
    pub(super) platform: Option<String>,
    pub(super) owner: Option<String>,
    pub(super) route: Route,
    pub(super) raw_row: Value,
}
