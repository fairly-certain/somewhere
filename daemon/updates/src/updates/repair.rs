//! Family-owned structured repair metadata emitted on update/convergence fault and soak
//! evidence so observers never need to scrape prose with regular expressions.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_names::{RELEASE_QUARANTINE_V1, UPDATES_CHECK_V1, UPDATES_GC_V1};

/// One bounded next action permitted by the owning family for a fault or soak condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermittedNextAction {
    pub capability: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub arguments: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_check: Option<String>,
}

/// Structured repair metadata owned by the updates/convergence family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairMetadata {
    pub root_condition: String,
    pub generation: String,
    pub remaining_repair_budget: u32,
    pub permitted_next_actions: Vec<PermittedNextAction>,
}

/// Builds structured [`RepairMetadata`] for a `fleet.converge.halted` event.
pub fn convergence_halted_metadata(
    wave_idx: usize,
    target: &str,
    target_version: &str,
    manifest_digest: Option<&str>,
    error_message: &str,
) -> RepairMetadata {
    let lower = error_message.to_ascii_lowercase();
    let is_disk = lower.contains("enospc")
        || lower.contains("no space left on device")
        || lower.contains("disk headroom")
        || lower.contains("insufficient space")
        || lower.contains("insufficient disk");
    let generation = format!("wave-{wave_idx}:{target_version}");

    if is_disk {
        return RepairMetadata {
            root_condition: "updates.local_disk_pressure".into(),
            generation,
            remaining_repair_budget: 1,
            permitted_next_actions: vec![
                PermittedNextAction {
                    capability: UPDATES_GC_V1.into(),
                    arguments: json!({
                        "subject": target,
                        "reason": format!("Local disk pressure during wave {wave_idx} upgrade to {target_version}"),
                    }),
                    rationale: Some(
                        "Reclaim stale update artifacts and generations to restore host disk headroom."
                            .into(),
                    ),
                    post_check: Some(UPDATES_CHECK_V1.into()),
                },
                PermittedNextAction {
                    capability: UPDATES_CHECK_V1.into(),
                    arguments: json!({}),
                    rationale: Some("Re-check host update state after GC.".into()),
                    post_check: None,
                },
            ],
        };
    }

    let mut quarantine_args = json!({
        "version": target_version,
        "reason": format!("fleet.converge.halted at wave {wave_idx} on {target}: {error_message}"),
    });
    if let Some(digest) = manifest_digest
        && let Some(obj) = quarantine_args.as_object_mut()
    {
        obj.insert("manifest_digest".into(), json!(digest));
    }

    RepairMetadata {
        root_condition: "updates.toxic_release".into(),
        generation,
        remaining_repair_budget: 1,
        permitted_next_actions: vec![
            PermittedNextAction {
                capability: RELEASE_QUARANTINE_V1.into(),
                arguments: quarantine_args,
                rationale: Some(
                    "Propose advisory release quarantine to halt further wave propagation.".into(),
                ),
                post_check: Some(UPDATES_CHECK_V1.into()),
            },
            PermittedNextAction {
                capability: UPDATES_CHECK_V1.into(),
                arguments: json!({}),
                rationale: Some("Re-check release manifest and host update status.".into()),
                post_check: None,
            },
        ],
    }
}
