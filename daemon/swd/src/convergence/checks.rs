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
