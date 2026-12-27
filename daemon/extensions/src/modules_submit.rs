//! Daemon-owned lifecycle and grant Intent submission helpers for [`crate::modules::Modules`].

use std::time::Duration;

use serde_json::Value;
use sw_core::Daemon;
use sw_kernel::{CapabilityName, ContextId, Intent, IntentKey, Principal, Reason, reason};

/// Typed settlement result for daemon-owned single-owner wake starts.
#[derive(Debug)]
pub(crate) enum SettledOutcome {
    Succeeded,
    GivingWay,
    Failed { reason: Reason, message: String },
    TimedOut(String),
}

/// Submits `capability` in `context` and awaits settlement up to `wait_for`, returning a
/// structured [`SettledOutcome`] with the exact refusal or terminal failure reason.
pub(crate) async fn submit_settled_outcome_in_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    wait_for: Duration,
    context: ContextId,
) -> SettledOutcome {
    let start_failed = || Reason::new("SW_MODULE_START_FAILED");
    let intent = match (
        IntentKey::new(key.to_owned()),
        CapabilityName::new(capability),
    ) {
        (Ok(key), Ok(capability)) => Intent {
            principal: Principal::Daemon(daemon.info().id),
            delegation: None,
            parent: None,
            key,
            capability,
            arguments,
            expires: None,
            preconditions: Vec::new(),
            context,
        },
        (Err(e), _) => {
            return SettledOutcome::Failed {
                reason: start_failed(),
                message: e.to_string(),
            };
        }
        (_, Err(e)) => {
            return SettledOutcome::Failed {
                reason: start_failed(),
                message: e.to_string(),
            };
        }
    };
    let mut changes = daemon.feed().changes();
    let operation = match daemon.submit(intent).await {
        Ok(
            sw_kernel::Submitted::Accepted { operation, .. }
            | sw_kernel::Submitted::Existing { operation }
            | sw_kernel::Submitted::Asked { operation, .. },
        ) => operation,
        Ok(other) => {
            return SettledOutcome::Failed {
                reason: start_failed(),
                message: format!("was not accepted: {other:?}"),
            };
        }
        Err(sw_core::CoreError::Refused(r)) if r.reason == reason::SW_DAEMON_GIVING_WAY => {
            return SettledOutcome::GivingWay;
        }
        Err(sw_core::CoreError::Refused(r)) => {
            return SettledOutcome::Failed {
                reason: r.reason,
                message: r.message,
            };
        }
        Err(e) => {
            return SettledOutcome::Failed {
                reason: start_failed(),
                message: e.to_string(),
            };
        }
    };
    let read_settled = async || -> Option<SettledOutcome> {
        let read = daemon.operation(operation).await.ok()??;
        if !read.record.settled() {
            return None;
        }
        if read.record.state.as_str() == "succeeded" {
            return Some(SettledOutcome::Succeeded);
        }
        let (reason, message) = match read.record.result.as_ref().and_then(|r| r.error.as_ref()) {
            Some(error) => (error.reason.clone(), error.message.clone()),
            None => (
                start_failed(),
                format!("start ended {}", read.record.state.as_str()),
            ),
        };
        Some(SettledOutcome::Failed { reason, message })
    };
    let wait = async {
        loop {
            changes.borrow_and_update();
            if let Some(outcome) = read_settled().await {
                return outcome;
            }
            if daemon.feed().is_closed() || changes.changed().await.is_err() {
                if let Some(outcome) = read_settled().await {
                    return outcome;
                }
                return SettledOutcome::GivingWay;
            }
        }
    };
    match tokio::time::timeout(wait_for, wait).await {
        Ok(outcome) => outcome,
        Err(_) => {
            SettledOutcome::TimedOut(format!("{operation} did not settle within {wait_for:?}"))
        }
    }
}

/// How long a start waits for each of its grants to settle.
pub(crate) const GRANT_WAIT: Duration = Duration::from_secs(60);

/// Submits `capability` as the daemon's own in `context` and waits for it to settle.
pub(crate) async fn submit_settled_in_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> Result<String, String> {
    submit_settled_within_context(daemon, key, capability, arguments, GRANT_WAIT, context).await
}

/// Submits `capability` as the daemon's own in `context` and waits up to `wait_for` for it to
/// settle.
pub(crate) async fn submit_settled_within_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    wait_for: Duration,
    context: ContextId,
) -> Result<String, String> {
    submit_settled_detail_in_context(daemon, key, capability, arguments, wait_for, context)
        .await
        .map(|(state, _)| state)
}

/// Submits `capability` in `context`, awaits settlement up to [`GRANT_WAIT`], and returns
/// `Ok(true)` only when it succeeded with `output["module"]["state"] == "ready"`.
pub(crate) async fn submit_settled_ready_in_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    context: ContextId,
) -> Result<bool, String> {
    submit_settled_detail_in_context(daemon, key, capability, arguments, GRANT_WAIT, context)
        .await
        .map(|(state, module_state)| {
            state == "succeeded" && module_state.as_deref() == Some("ready")
        })
}

async fn submit_settled_detail_in_context(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
    wait_for: Duration,
    context: ContextId,
) -> Result<(String, Option<String>), String> {
    let intent = Intent {
        principal: Principal::Daemon(daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).map_err(|e| e.to_string())?,
        capability: CapabilityName::new(capability).map_err(|e| e.to_string())?,
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context,
    };
    let mut changes = daemon.feed().changes();
    let operation = match daemon.submit(intent).await.map_err(|e| e.to_string())? {
        sw_kernel::Submitted::Accepted { operation, .. }
        | sw_kernel::Submitted::Existing { operation } => operation,
        other => return Err(format!("was not accepted: {other:?}")),
    };
    let read_settled = async || -> Result<Option<(String, Option<String>)>, String> {
        let Some(read) = daemon
            .operation(operation)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        if !read.record.settled() {
            return Ok(None);
        }
        let state = read.record.state.as_str().to_owned();
        let module_state = read
            .record
            .result
            .as_ref()
            .and_then(|r| r.output.get("module"))
            .and_then(|m| m.get("state"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let outcome = match read.record.result.as_ref().and_then(|r| r.error.as_ref()) {
            Some(error) if state != "succeeded" => {
                format!("{state}: {} {}", error.reason, error.message)
            }
            _ => state,
        };
        Ok(Some((outcome, module_state)))
    };
    let wait = async {
        loop {
            changes.borrow_and_update();
            if let Some(outcome) = read_settled().await? {
                return Ok(outcome);
            }
            if daemon.feed().is_closed() || changes.changed().await.is_err() {
                if let Some(outcome) = read_settled().await? {
                    return Ok(outcome);
                }
                return Err(format!("{operation} did not settle before daemon stopped"));
            }
        }
    };
    match tokio::time::timeout(wait_for, wait).await {
        Ok(result) => result,
        Err(_) => Err(format!("{operation} did not settle within {wait_for:?}")),
    }
}

/// Merges global `[bundles.<id>].settings` with a Context override (shallow object merge;
/// Context keys win).
pub(crate) fn merge_settings(global: Option<&Value>, ctx: Option<&Value>) -> Option<Value> {
    match (global, ctx) {
        (None, None) => None,
        (Some(g), None) => Some(g.clone()),
        (None, Some(c)) => Some(c.clone()),
        (Some(Value::Object(g)), Some(Value::Object(c))) => {
            let mut merged = g.clone();
            for (k, v) in c {
                merged.insert(k.clone(), v.clone());
            }
            Some(Value::Object(merged))
        }
        (Some(_), Some(c)) => Some(c.clone()),
    }
}

/// Validates configured global and Context-scoped settings (including effective `{}` when
/// `manifest` declares `config_schema` and no `[bundles.<id>]` block is configured) against
/// its `config_schema`, failing closed with `SW_CONFIG_VALIDATION_FAILED`.
pub(crate) fn validate_configured_settings(
    manifest: &crate::manifest::Manifest,
    global: &std::collections::BTreeMap<String, Value>,
    per_context: &std::collections::BTreeMap<ContextId, std::collections::BTreeMap<String, Value>>,
) -> Result<(), crate::ExtensionError> {
    let id = manifest.id();
    let global_val = global.get(id);
    let default_ctx = ContextId::default();
    let any_ctx_configured = per_context.values().any(|m| m.contains_key(id));
    if let Some(val) = global_val {
        let default_override = per_context.get(&default_ctx).and_then(|m| m.get(id));
        if let Some(merged) = merge_settings(Some(val), default_override) {
            manifest.validate_settings(&merged)?;
        }
    } else if !any_ctx_configured && manifest.config_schema().is_some() {
        manifest.validate_settings(&serde_json::json!({}))?;
    }
    for (ctx, ctx_map) in per_context {
        if let Some(ctx_val) = ctx_map.get(id) {
            if let Some(merged) = merge_settings(global_val, Some(ctx_val)) {
                manifest.validate_settings(&merged)?;
            }
        } else if let Some(val) = global_val
            && *ctx != default_ctx
        {
            manifest.validate_settings(val)?;
        }
    }
    Ok(())
}

impl crate::modules::Modules {
    /// Records current host config `[bundles.<id>].trust` tiers enforced on cold-start reloads.
    pub(crate) fn set_desired_trust(
        &self,
        desired: std::collections::BTreeMap<String, crate::installed::Trust>,
    ) {
        *self
            .desired_trust
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = desired;
    }

    /// Updates the O(log B) `bundle_id -> offered digests` secondary index used by single-Context
    /// failure queries (`Gate P3`).
    pub(crate) fn index_offered_digest(
        &self,
        bundle: &str,
        added: sw_digest::Digest<sw_digest::Bundle>,
        removed: Option<sw_digest::Digest<sw_digest::Bundle>>,
    ) {
        let mut idx = self
            .offered_by_bundle
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        idx.entry(bundle.to_owned()).or_default().insert(added);
        if let Some(old) = removed
            && let Some(set) = idx.get_mut(bundle)
        {
            set.remove(&old);
        }
    }

    /// Returns the offered Generation digests for `bundle` in O(log B + g_bundle).
    pub(crate) fn digests_for_bundle(
        &self,
        bundle: &str,
    ) -> Vec<sw_digest::Digest<sw_digest::Bundle>> {
        self.offered_by_bundle
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(bundle)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Restores Context-scoped role templates from persisted `context_generations` pins at boot
    /// before routing is exposed so a v1-pinned sibling keeps its v1 role/matchers even when
    /// active v2 renames or drops that role (P1 #8/#9).
    pub(crate) fn restore_pinned_role_templates(&self, forbidden: &sw_bundle::Forbidden) {
        for ((bundle, ctx), pinned_digest) in self.context_generations.snapshot() {
            if self.active_generation_of(&bundle) == Some(pinned_digest) {
                continue;
            }
            let Some(offer) = self.offered_read().get(&pinned_digest).cloned() else {
                continue;
            };
            if let crate::modules::Behind::Installed(inst) = &offer.code {
                self.roles.refresh_bundle_in(inst, forbidden, &ctx);
            }
        }
    }

    /// Atomically swaps `offered` and `running` during hot-upgrade/rollback while preserving
    /// any outgoing generation still serving a sibling Context or retained on disk.
    pub(crate) fn commit_upgraded_process(
        &self,
        bundle_id: &str,
        bundle_dir: &std::path::Path,
        final_installed: &crate::installed::Installed,
        new_key: crate::modules::ProcessKey,
        candidate_proc: std::sync::Arc<crate::host::Process>,
        old_key: Option<&crate::modules::ProcessKey>,
    ) {
        use std::sync::PoisonError;
        let new_digest = new_key.digest;
        let mut offered = self.offered.write().unwrap_or_else(PoisonError::into_inner);
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        offered.insert(
            new_digest,
            crate::modules::Offer {
                manifest: final_installed.manifest.clone(),
                code: crate::modules::Behind::Installed(final_installed.clone()),
            },
        );
        running.insert(
            new_key.clone(),
            crate::modules::Running::Process(candidate_proc),
        );
        if let Some(old) = old_key
            && old != &new_key
        {
            running.remove(old);
        }
        let desired_trust = self
            .desired_trust
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut removed_old = None;
        if let Some(old) = old_key
            && old.digest != new_digest
        {
            let old_still_running = running.keys().any(|k| k.digest == old.digest);
            if let Some(mut surviving) =
                crate::installed::find_generation_installed(bundle_dir, &old.digest)
            {
                if crate::bundle_lock::apply_host_trust_one(
                    &mut surviving,
                    &desired_trust,
                    &self.settings.ceilings,
                )
                .is_ok()
                {
                    offered.insert(
                        old.digest,
                        crate::modules::Offer {
                            manifest: surviving.manifest.clone(),
                            code: crate::modules::Behind::Installed(surviving),
                        },
                    );
                } else {
                    offered.remove(&old.digest);
                    removed_old = Some(old.digest);
                }
            } else if !old_still_running
                && !offered.get(&old.digest).is_some_and(|offer| {
                    matches!(
                        &offer.code,
                        crate::modules::Behind::Installed(prev)
                            if prev.dir != bundle_dir
                                && std::fs::symlink_metadata(&prev.dir)
                                    .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                                && prev.executable.is_file()
                    )
                })
            {
                offered.remove(&old.digest);
                removed_old = Some(old.digest);
            }
        }
        drop(running);
        drop(offered);
        self.index_offered_digest(bundle_id, new_digest, removed_old);
    }
}
