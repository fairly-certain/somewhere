//! Bundle and sandbox steps.
//!
//! - A bundle upgrades here through `kernel.module.upgrade.v1`, or is synced on the peer
//!   `target_host` names through `bundle.sync.v1`. Its `digest` is the bundle's own expected
//!   generation, given only by a standalone `bundle.sync.v1`: a fleet run never forwards the
//!   host release's manifest digest as one.
//! - A sandbox upgrades through `guest.upgrade.v1` with this host's staged release, built for
//!   the sandbox's own platform (the `machines` View's `platform`). A sandbox another daemon
//!   owns is refused: this host never sends its own filesystem path or architecture to
//!   another host, whose own convergence stages and upgrades its guests.

use serde_json::{Map, Value, json};

use super::journal::{Applied, Change};
use super::releases::host_guest_platform;
use super::{LiveConvergenceExecutor, Route};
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

    /// The platform of `sandbox`'s guest, from its `machines` row; this host's when the row
    /// names none, as a local guest runs this host's architecture.
    async fn guest_platform(&self, sandbox: &str) -> Result<String, TargetOutcome> {
        let rows = self.dispatch.view_rows("machines").await;
        let named = rows.iter().find(|row| {
            row.get("machine")
                .and_then(Value::as_str)
                .is_some_and(|m| m.eq_ignore_ascii_case(sandbox))
        });
        let platform = named
            .and_then(|row| row.get("platform"))
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty() && *p != "unknown");
        match platform {
            None => Ok(host_guest_platform().to_owned()),
            Some(p) if GUEST_PLATFORMS.contains(&p) => Ok(p.to_owned()),
            Some(p) => Err(TargetOutcome::Failed {
                reason: reason::SW_CONVERGE_TARGET_UNSUPPORTED,
                message: format!(
                    "sandbox {sandbox} runs {p}, for which no release carries a guest agent"
                ),
            }),
        }
    }

    pub(super) async fn upgrade_sandbox_step(
        &self,
        ctx: &StepContext,
        sandbox: &str,
        version: &str,
        pinned: Option<&str>,
    ) -> TargetOutcome {
        let guest = sw_names::GUEST_UPGRADE_V1;
        if let Some(owner) = self
            .dispatch
            .owner_of(guest, &json!({"machine": sandbox}))
            .await
        {
            return TargetOutcome::Failed {
                reason: reason::SW_CONVERGE_TARGET_UNSUPPORTED,
                message: format!(
                    "sandbox {sandbox} is owned by peer {owner}: this host never sends its own guest agent path or architecture to another host; converge {owner}'s host to {version} and upgrade the sandbox there"
                ),
            };
        }
        let platform = match self.guest_platform(sandbox).await {
            Ok(p) => p,
            Err(refused) => return refused,
        };
        let artifacts = match self.releases.artifacts(version, &platform, pinned) {
            Ok(a) => a,
            Err(why) if pinned.is_some() && why.contains("pinned manifest digest") => {
                return TargetOutcome::Failed {
                    reason: reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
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
        let args = json!({
            "machine": sandbox,
            "target_version": version,
            "manifest_json": artifacts.manifest_json,
            "manifest_sig": artifacts.manifest_sig,
            "binary": artifacts.guest_binary.display().to_string(),
        });
        let outcome = self
            .carry(ctx, &Route::Local, guest, args, sandbox, version)
            .await;
        match outcome {
            TargetOutcome::Succeeded { mut detail } => {
                if let Some(map) = detail.as_object_mut() {
                    map.insert("manifest_digest".into(), json!(artifacts.manifest_digest));
                    map.insert("platform".into(), json!(artifacts.platform));
                }
                TargetOutcome::Succeeded { detail }
            }
            other => other,
        }
    }
}
