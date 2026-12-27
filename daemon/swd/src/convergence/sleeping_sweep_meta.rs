//! Manifest metadata parsing, wake launch-identity extraction, and strict affirmative
//! `guest.upgrade.v1` receipt verification for sleeping VM sweeps.

use serde_json::Value;

use super::DEFAULT_GUEST_CONTROL_PROTOCOL;

/// Affirmative `status` / `guest_upgrade_status` values accepted from `guest.upgrade.v1`.
pub const AFFIRMATIVE_UPGRADE_STATUSES: &[&str] = &["upgraded", "up_to_date", "succeeded", "ok"];

/// Returns `true` iff `status` is an explicit affirmative upgrade status.
pub fn is_affirmative_upgrade_status(status: &str) -> bool {
    AFFIRMATIVE_UPGRADE_STATUSES.contains(&status.trim().to_ascii_lowercase().as_str())
}

/// Checks whether a `guest_upgrade_status` / `status` string represents a failure outcome.
pub fn is_failed_upgrade_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "rolled_back" | "refused" | "failed" | "probe_failed" | "degraded" | "partial" | "unknown"
    )
}

/// Extracts `(generation, boot_id)` from a `machine.start.v1` receipt detail object.
pub fn parse_wake_identity(detail: &Value) -> (Option<u64>, Option<String>) {
    let generation = [
        "/output/machine/row/resource/generation",
        "/output/machine/row/generation",
        "/output/machine/generation",
        "/output/resource/generation",
        "/output/generation",
        "/machine/row/resource/generation",
        "/machine/row/generation",
        "/machine/generation",
        "/resource/generation",
        "/generation",
    ]
    .into_iter()
    .find_map(|ptr| detail.pointer(ptr).and_then(Value::as_u64));
    let boot_id = [
        "/output/machine/boot_id",
        "/output/machine/row/boot_id",
        "/output/machine/row/resource/boot_id",
        "/output/boot_id",
        "/machine/boot_id",
        "/machine/row/boot_id",
        "/machine/row/resource/boot_id",
        "/boot_id",
    ]
    .into_iter()
    .find_map(|ptr| {
        detail
            .pointer(ptr)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    (generation, boot_id)
}

/// Extracts `(generation, boot_id)` from a live `machines` View row.
pub fn row_launch_identity(row: &Value) -> (Option<u64>, Option<String>) {
    let generation = row
        .get("generation")
        .and_then(Value::as_u64)
        .or_else(|| row.pointer("/resource/generation").and_then(Value::as_u64))
        .or_else(|| {
            row.pointer("/row/resource/generation")
                .and_then(Value::as_u64)
        })
        .or_else(|| row.pointer("/row/generation").and_then(Value::as_u64));
    let boot_id = row
        .get("boot_id")
        .or_else(|| row.pointer("/resource/boot_id"))
        .or_else(|| row.pointer("/row/boot_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    (generation, boot_id)
}

/// Metadata extracted from `release-manifest.json` affecting sleeping VM sweeps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseSweepMeta {
    pub security_mandatory: bool,
    pub guest_control_min: Option<u64>,
}

impl ReleaseSweepMeta {
    /// Parses sleeping-sweep metadata from raw `release-manifest.json` text.
    pub fn from_manifest_json(text: &str) -> Self {
        Self::try_from_manifest_json(text).unwrap_or_default()
    }

    /// Parses sleeping-sweep metadata strictly, rejecting invalid JSON and mistyped fields.
    pub fn try_from_manifest_json(text: &str) -> Result<Self, String> {
        let val = serde_json::from_str::<Value>(text)
            .map_err(|e| format!("invalid release-manifest.json: {e}"))?;
        Self::try_from_manifest_value(&val)
    }

    /// Parses sleeping-sweep metadata strictly from a decoded JSON value.
    pub fn try_from_manifest_value(val: &Value) -> Result<Self, String> {
        let Some(obj) = val.as_object() else {
            return Err("release-manifest.json must be a JSON object".into());
        };
        let security_mandatory = match obj.get("security_mandatory") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("security_mandatory must be a boolean".into()),
        };
        let guest_control_min = match obj.get("protocols") {
            None => None,
            Some(Value::Object(protocols)) => match protocols.get("guest_control") {
                None => None,
                Some(Value::Object(gc)) => match gc.get("min") {
                    None => None,
                    Some(v) => {
                        let Some(n) = v.as_u64() else {
                            return Err(
                                "protocols.guest_control.min must be a non-negative integer".into(),
                            );
                        };
                        Some(n)
                    }
                },
                Some(_) => return Err("protocols.guest_control must be an object".into()),
            },
            Some(_) => return Err("protocols must be an object".into()),
        };
        Ok(Self {
            security_mandatory,
            guest_control_min,
        })
    }

    /// Parses sleeping-sweep metadata leniently from a decoded manifest JSON value.
    pub fn from_manifest_value(val: &Value) -> Self {
        Self::try_from_manifest_value(val).unwrap_or_default()
    }

    /// Returns `true` when this manifest requires waking a VM running `protocol`.
    pub fn requires_sleeping_sweep_for(&self, protocol: Option<u64>) -> bool {
        if self.security_mandatory {
            return true;
        }
        let Some(min_proto) = self.guest_control_min else {
            return false;
        };
        min_proto > protocol.unwrap_or(DEFAULT_GUEST_CONTROL_PROTOCOL)
    }

    /// Returns `true` when the release manifest mandates sweeping at least one sleeping VM.
    pub fn requires_sleeping_sweep(&self, sleeping_protocols: &[Option<u64>]) -> bool {
        if self.security_mandatory {
            return true;
        }
        sleeping_protocols
            .iter()
            .any(|p| self.requires_sleeping_sweep_for(*p))
    }
}

/// Verifies a `guest.upgrade.v1` success receipt against `target_version`.
///
/// Fails closed on `null`, empty `{}`, missing affirmative success (`upgraded: true` or
/// `status`/`guest_upgrade_status` in `["upgraded", "up_to_date", "succeeded", "ok"]`),
/// non-affirmative status values (e.g. `"degraded"`, `"partial"`, `"rolled_back"`),
/// missing post-upgrade version evidence (`to_version`, `guestd_version`, `post_version`),
/// or a version mismatch (ignoring a leading `v`). Never trusts `target_version` alone.
pub fn verify_upgraded_receipt(
    sandbox: &str,
    target_version: &str,
    detail: &Value,
) -> Result<(), String> {
    let Some(obj) = detail.as_object() else {
        return Err(format!(
            "guest.upgrade.v1 returned non-object receipt for {sandbox}"
        ));
    };
    if obj.is_empty() {
        return Err(format!(
            "guest.upgrade.v1 returned empty receipt for {sandbox}"
        ));
    }
    let field = |k: &str| {
        detail
            .get("output")
            .and_then(|o| o.get(k))
            .or_else(|| detail.pointer("/output/machine/row").and_then(|r| r.get(k)))
            .or_else(|| detail.pointer("/output/machine").and_then(|m| m.get(k)))
            .or_else(|| detail.get(k))
    };
    let upgraded_flag = field("upgraded").and_then(Value::as_bool);
    if upgraded_flag == Some(false) {
        return Err(format!(
            "guest.upgrade.v1 reported upgraded=false for {sandbox}"
        ));
    }
    let mut status_ok = false;
    for key in ["guest_upgrade_status", "status"] {
        if let Some(v) = field(key) {
            let Some(st) = v.as_str() else {
                return Err(format!(
                    "guest.upgrade.v1 reported non-string {key} for {sandbox}: {v}"
                ));
            };
            if !is_affirmative_upgrade_status(st) {
                return Err(format!(
                    "guest.upgrade.v1 reported non-affirmative {key} {st} for {sandbox}"
                ));
            }
            status_ok = true;
        }
    }
    if upgraded_flag != Some(true) && !status_ok {
        return Err(format!(
            "guest.upgrade.v1 receipt for {sandbox} lacks affirmative success (upgraded=true or status in {AFFIRMATIVE_UPGRADE_STATUSES:?})"
        ));
    }
    // Never trust `target_version` (input echo) as proof of installation.
    let reported = ["to_version", "guestd_version", "post_version"]
        .into_iter()
        .find_map(|k| {
            field(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let Some(reported) = reported else {
        return Err(format!(
            "guest.upgrade.v1 returned no post-upgrade version (to_version/guestd_version/post_version) for {sandbox} (expected {target_version})"
        ));
    };
    let want = target_version.trim_start_matches('v');
    let got = reported.trim_start_matches('v');
    if got != want {
        return Err(format!(
            "guest.upgrade.v1 reported version {reported} for {sandbox}, expected {target_version}"
        ));
    }
    Ok(())
}
