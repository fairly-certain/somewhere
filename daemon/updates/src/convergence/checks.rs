//! The checks every convergence verb runs before it changes anything: the executor is
//! enabled, the release is not quarantined (in the durable store or the `updates` View), and
//! how a step's evidence is read from its detail or the peer output it carries.

use serde_json::Value;
use sw_core::DaemonSlot;
use sw_kernel::{Budget, EffectError, ViewRequest};

use super::{ConvergenceExecutor, failed_err, reason};
use crate::updates::QuarantineStore;

pub(super) fn ensure_enabled(
    executor: &dyn ConvergenceExecutor,
    capability: &str,
) -> Result<(), EffectError> {
    if executor.is_enabled() {
        return Ok(());
    }
    Err(failed_err(
        reason::SW_CONVERGE_DISABLED,
        format!(
            "{capability} is disabled: no live convergence executor is configured and updates.experimental_convergence is false"
        ),
    ))
}

pub(super) async fn ensure_not_quarantined(
    quarantines: &QuarantineStore,
    daemon: &DaemonSlot,
    executor: &dyn ConvergenceExecutor,
    version: &str,
    manifest_digest: Option<&str>,
    allow_quarantined: bool,
) -> Result<(), EffectError> {
    if allow_quarantined {
        return Ok(());
    }
    if let Err(err) = quarantines.reload() {
        return Err(failed_err(
            reason::SW_RELEASE_QUARANTINED,
            format!(
                "cannot verify release {version} is not quarantined: durable quarantine store could not be read ({err})"
            ),
        ));
    }
    if let Some(entry) = quarantines.active_for(version, manifest_digest) {
        let matched = if entry.version == version {
            format!("release {version}")
        } else {
            format!(
                "release {version} (digest {} matches quarantined release {})",
                manifest_digest.unwrap_or_default().trim(),
                entry.version
            )
        };
        return Err(failed_err(
            reason::SW_RELEASE_QUARANTINED,
            format!(
                "{matched} is quarantined ({}) — pass allow_quarantined=true or clear the quarantine first",
                entry.reason
            ),
        ));
    }
    match executor.quarantined_in_view(version, manifest_digest).await {
        Ok(None) => {}
        Ok(Some(why)) => {
            return Err(failed_err(
                reason::SW_RELEASE_QUARANTINED,
                format!(
                    "release {version} is quarantined in the updates View ({why}) — pass allow_quarantined=true or clear the quarantine first"
                ),
            ));
        }
        Err(err) => {
            return Err(failed_err(
                reason::SW_RELEASE_QUARANTINED,
                format!(
                    "cannot verify release {version} is not quarantined: updates View could not be read ({err})"
                ),
            ));
        }
    }
    let target_digest = manifest_digest.map(str::trim).filter(|d| !d.is_empty());
    if let Some(handle) = daemon.get() {
        let page = handle
            .catalogue_view(ViewRequest {
                view: crate::updates::VIEW.into(),
                operation: None,
                budget: Budget {
                    rows: None,
                    bytes: None,
                },
                offset: 0,
                principal: None,
                delegation: None,
                arguments: Default::default(),
                context: Default::default(),
            })
            .await
            .map_err(|err| {
                failed_err(
                    reason::SW_RELEASE_QUARANTINED,
                    format!(
                        "cannot verify release {version} is not quarantined: updates View could not be read ({err})"
                    ),
                )
            })?;
        for row in page.rows {
            let Some(cur) = row.get("current").or(Some(&row)) else {
                continue;
            };
            if cur.get("kind").and_then(Value::as_str) != Some("quarantine")
                || cur.get("quarantined").and_then(Value::as_bool) != Some(true)
            {
                continue;
            }
            let row_version = cur.get("version").and_then(Value::as_str);
            let row_digest = cur.get("manifest_digest").and_then(Value::as_str);
            let version_match = row_version == Some(version);
            let digest_match = target_digest.is_some_and(|want| {
                row_digest.is_some_and(|got| crate::updates::quarantine::digests_match(got, want))
            });
            if version_match || digest_match {
                let why = cur
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("quarantined in updates View");
                let matched = if version_match {
                    format!("release {version}")
                } else {
                    format!(
                        "release {version} (digest {} matches quarantined release {})",
                        target_digest.unwrap_or_default(),
                        row_version.unwrap_or("unknown")
                    )
                };
                return Err(failed_err(
                    reason::SW_RELEASE_QUARANTINED,
                    format!(
                        "{matched} is quarantined in the updates View ({why}) — pass allow_quarantined=true or clear the quarantine first"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// A member of a step's detail, or of the peer output it carries.
pub(super) fn evidence<'v>(detail: &'v Value, member: &str) -> Option<&'v Value> {
    detail
        .get(member)
        .or_else(|| detail.pointer(&format!("/output/{member}")))
        .filter(|v| !v.is_null())
}

/// The trust tier a `bundle.sync.v1` step reports it applied, checked against the one the
/// caller requested. A non-dry-run sync with a requested tier counts only when the applying
/// capability (or the peer's receipt) explicitly names that same tier: an omitted tier is
/// refused as a mismatched one is, so a peer that does not say what it applied never counts
/// as synced. A dry run applies none.
pub(super) fn applied_trust(
    bundle: &str,
    requested: Option<&str>,
    detail: &Value,
    dry_run: bool,
) -> Result<Option<String>, EffectError> {
    let applied = evidence(detail, "trust")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let Some(want) = requested.filter(|_| !dry_run) else {
        return Ok(applied);
    };
    match applied.as_deref() {
        Some(got) if got == want => Ok(applied),
        Some(got) => Err(failed_err(
            reason::SW_BUNDLE_SYNC_FAILED,
            format!("bundle {bundle} was applied with trust {got}, not the requested {want}"),
        )),
        None => Err(failed_err(
            reason::SW_BUNDLE_SYNC_FAILED,
            format!(
                "bundle {bundle}'s sync did not report the trust tier it applied, so the requested {want} is not verified; it does not count as synced"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_requested_trust_tier_must_be_reported_explicitly() {
        let peer = |trust: Option<&str>| json!({"output": {"bundle": "acme", "trust": trust}});
        let ok = applied_trust("acme", Some("trusted"), &peer(Some("trusted")), false);
        assert_eq!(ok.unwrap().as_deref(), Some("trusted"));
        let omitted = applied_trust("acme", Some("trusted"), &peer(None), false).unwrap_err();
        assert_eq!(omitted.reason, reason::SW_BUNDLE_SYNC_FAILED);
        assert!(
            omitted.message.contains("did not report"),
            "{}",
            omitted.message
        );
        let mismatched =
            applied_trust("acme", Some("trusted"), &peer(Some("untrusted")), false).unwrap_err();
        assert!(
            mismatched.message.contains("untrusted"),
            "{}",
            mismatched.message
        );
        // A dry run applies no tier, and a sync that requested none takes what it applied.
        assert_eq!(
            applied_trust("acme", Some("trusted"), &peer(None), true).unwrap(),
            None
        );
        assert_eq!(
            applied_trust("acme", None, &peer(Some("untrusted")), false)
                .unwrap()
                .as_deref(),
            Some("untrusted")
        );
    }

    #[tokio::test]
    async fn unreadable_quarantine_store_or_view_and_federated_row_block_admission() {
        let dir = tempfile::tempdir().unwrap();
        let q_path = dir.path().join("quarantine.json");
        let store = QuarantineStore::durable(q_path.clone()).unwrap();
        std::fs::write(&q_path, "{corrupt json").unwrap();
        let noop_exec = crate::convergence::DefaultConvergenceExecutor::default();
        let empty_slot = sw_core::Composer::new().daemon();

        let err = ensure_not_quarantined(&store, &empty_slot, &noop_exec, "v0.47.0", None, false)
            .await
            .expect_err("corrupt quarantine.json must fail closed");
        assert_eq!(err.reason, reason::SW_RELEASE_QUARANTINED);
        assert!(
            err.message.contains("durable quarantine store"),
            "{}",
            err.message
        );

        #[derive(Debug)]
        struct ViewExec(Result<Option<String>, String>);
        impl ConvergenceExecutor for ViewExec {
            fn upgrade_host<'a>(
                &'a self,
                _: &'a crate::convergence::StepContext,
                _: &'a str,
                _: &'a str,
                _: Option<&'a str>,
                _: bool,
            ) -> sw_kernel::EffectFuture<'a, crate::convergence::TargetOutcome> {
                Box::pin(async {
                    crate::convergence::TargetOutcome::Succeeded { detail: json!({}) }
                })
            }
            fn upgrade_gateway<'a>(
                &'a self,
                _: &'a crate::convergence::StepContext,
                _: &'a str,
                _: &'a str,
                _: Option<&'a str>,
            ) -> sw_kernel::EffectFuture<'a, crate::convergence::TargetOutcome> {
                Box::pin(async {
                    crate::convergence::TargetOutcome::Succeeded { detail: json!({}) }
                })
            }
            fn sync_bundle<'a>(
                &'a self,
                _: &'a crate::convergence::StepContext,
                _: &'a str,
                _: Option<&'a str>,
                _: Option<&'a str>,
                _: Option<&'a str>,
                _: Option<&'a str>,
                _: bool,
            ) -> sw_kernel::EffectFuture<'a, crate::convergence::TargetOutcome> {
                Box::pin(async {
                    crate::convergence::TargetOutcome::Succeeded { detail: json!({}) }
                })
            }
            fn upgrade_sandbox<'a>(
                &'a self,
                _: &'a crate::convergence::StepContext,
                _: &'a str,
                _: &'a str,
                _: Option<&'a str>,
            ) -> sw_kernel::EffectFuture<'a, crate::convergence::TargetOutcome> {
                Box::pin(async {
                    crate::convergence::TargetOutcome::Succeeded { detail: json!({}) }
                })
            }
            fn rollback_target<'a>(
                &'a self,
                _: &'a crate::convergence::StepContext,
                _: &'a str,
                _: &'a str,
                _: &'a str,
            ) -> sw_kernel::EffectFuture<'a, Result<(), String>> {
                Box::pin(async { Ok(()) })
            }
            fn quarantined_in_view<'a>(
                &'a self,
                _: &'a str,
                _: Option<&'a str>,
            ) -> sw_kernel::EffectFuture<'a, Result<Option<String>, String>> {
                let out = self.0.clone();
                Box::pin(async move { out })
            }
        }

        let clean = QuarantineStore::new();
        let err_view = ensure_not_quarantined(
            &clean,
            &empty_slot,
            &ViewExec(Err("updates view unavailable".into())),
            "v0.47.0",
            None,
            false,
        )
        .await
        .expect_err("unreadable updates View must fail closed");
        assert_eq!(err_view.reason, reason::SW_RELEASE_QUARANTINED);
        assert!(
            err_view.message.contains("updates View could not be read"),
            "{}",
            err_view.message
        );

        let err_fed = ensure_not_quarantined(
            &clean,
            &empty_slot,
            &ViewExec(Ok(Some("quarantined on peer studio".into()))),
            "v0.47.0",
            Some("sha256:1111"),
            false,
        )
        .await
        .expect_err("federated quarantine row must block admission");
        assert_eq!(err_fed.reason, reason::SW_RELEASE_QUARANTINED);
        assert!(
            err_fed.message.contains("quarantined on peer studio"),
            "{}",
            err_fed.message
        );
    }

    #[test]
    fn fleet_converge_schema_and_limit_reject_canary_soak_over_600_seconds() {
        let schema: Value =
            serde_json::from_str(crate::convergence::handlers::FLEET_CONVERGE_INPUT_FOR_TEST)
                .unwrap();
        assert_eq!(schema["properties"]["canary_soak_secs"]["maximum"], 600);
        assert!(crate::convergence::handlers::validate_canary_soak_secs(Some(600)).is_ok());
        let err = crate::convergence::handlers::validate_canary_soak_secs(Some(601))
            .expect_err("601s soak must be rejected");
        assert_eq!(err.reason, reason::SW_CONVERGE_ARGUMENTS);
        assert!(err.message.contains("601"), "{}", err.message);
    }
}
