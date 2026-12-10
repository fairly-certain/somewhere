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
    version: &str,
    allow_quarantined: bool,
) -> Result<(), EffectError> {
    if allow_quarantined {
        return Ok(());
    }
    if let Some(entry) = quarantines.active(version) {
        return Err(failed_err(
            reason::SW_RELEASE_QUARANTINED,
            format!(
                "release {version} is quarantined ({}) — pass allow_quarantined=true or clear the quarantine first",
                entry.reason
            ),
        ));
    }
    if let Some(handle) = daemon.get()
        && let Ok(page) = handle
            .view(ViewRequest {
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
    {
        for row in page.rows {
            let Some(cur) = row.get("current") else {
                continue;
            };
            if cur.get("kind").and_then(Value::as_str) == Some("quarantine")
                && cur.get("version").and_then(Value::as_str) == Some(version)
                && cur.get("quarantined").and_then(Value::as_bool) == Some(true)
            {
                let why = cur
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("quarantined in updates View");
                return Err(failed_err(
                    reason::SW_RELEASE_QUARANTINED,
                    format!(
                        "release {version} is quarantined in the updates View ({why}) — pass allow_quarantined=true or clear the quarantine first"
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
}
