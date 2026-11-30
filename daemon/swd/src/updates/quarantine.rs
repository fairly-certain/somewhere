//! `release.quarantine.v1`: marks or clears a release version as quarantined and folds
//! `quarantine:<version>` rows into the `updates` View so `fleet.converge.v1` and peers
//! refuse deploying toxic releases (`SW_RELEASE_QUARANTINED`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_kernel::describe::{Describe, Prerequisite};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Receipt, SchemaDoc,
};

use super::{Verb, reason};
use crate::SwdError;

pub(crate) const INPUT_SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"required":["version","reason"],"properties":{"version":{"type":"string","minLength":1,"maxLength":128},"manifest_digest":{"type":"string","minLength":1,"maxLength":128},"reason":{"type":"string","minLength":1,"maxLength":512},"clear":{"type":"boolean"}}}"#;
pub(crate) const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"key":{"type":"string"},"version":{"type":"string"},"manifest_digest":{"type":"string"},"quarantined":{"type":"boolean"},"reason":{"type":"string"},"updated_at":{"type":"string"},"rows":{"type":"array"}}}"#;

/// A quarantined release entry tracked in memory and replicated via the `updates` View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    pub reason: String,
    pub quarantined: bool,
    pub updated_at: Timestamp,
}

/// Shared quarantine registry read by `host.upgrade.v1` and `fleet.converge.v1`.
#[derive(Debug, Default)]
pub struct QuarantineStore {
    entries: Mutex<BTreeMap<String, QuarantineEntry>>,
}

impl QuarantineStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, QuarantineEntry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set(&self, entry: QuarantineEntry) {
        self.lock().insert(entry.version.clone(), entry);
    }

    pub fn active(&self, version: &str) -> Option<QuarantineEntry> {
        self.lock()
            .get(version)
            .filter(|entry| entry.quarantined)
            .cloned()
    }

    pub fn list(&self) -> Vec<QuarantineEntry> {
        self.lock().values().cloned().collect()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseQuarantineInput {
    pub version: String,
    #[serde(default)]
    pub manifest_digest: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub clear: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseQuarantineOutput {
    pub key: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    pub quarantined: bool,
    pub reason: String,
    pub updated_at: Timestamp,
    pub rows: Vec<Value>,
}

pub(crate) struct ReleaseQuarantine {
    pub(crate) store: Arc<QuarantineStore>,
    pub(crate) clock: Arc<dyn Clock>,
}

impl Verb for ReleaseQuarantine {
    const NAME: &'static str = "release.quarantine.v1";
}

impl ReleaseQuarantine {
    fn execute_sync(&self, raw: &Value) -> Result<Receipt, EffectError> {
        let input: ReleaseQuarantineInput = serde_json::from_value(raw.clone()).map_err(|e| {
            EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                format!("invalid {} arguments: {e}", Self::NAME),
            )
        })?;
        let version = input.version.trim().to_owned();
        let reason_text = input.reason.trim().to_owned();
        if version.is_empty() || reason_text.is_empty() {
            return Err(EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                "release.quarantine.v1 requires non-empty version and reason",
            ));
        }
        let quarantined = !input.clear.unwrap_or(false);
        let now = self.clock.now();
        let entry = QuarantineEntry {
            version: version.clone(),
            manifest_digest: input.manifest_digest.clone(),
            reason: reason_text.clone(),
            quarantined,
            updated_at: now,
        };
        self.store.set(entry);

        let key = format!("quarantine:{version}");
        let row = json!({
            "key": key,
            "kind": "quarantine",
            "version": version,
            "manifest_digest": input.manifest_digest,
            "quarantined": quarantined,
            "reason": reason_text,
            "updated_at": now,
        });
        let output_val = ReleaseQuarantineOutput {
            key,
            version: version.clone(),
            manifest_digest: input.manifest_digest,
            quarantined,
            reason: reason_text.clone(),
            updated_at: now,
            rows: vec![row],
        };
        let Value::Object(output) = serde_json::to_value(output_val).unwrap_or_default() else {
            return Err(EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                "failed to serialize quarantine output",
            ));
        };
        let summary = if quarantined {
            format!("Quarantined release {version}: {reason_text}.")
        } else {
            format!("Cleared quarantine for release {version}: {reason_text}.")
        };
        Ok(Receipt {
            provider: sw_core::DAEMON_PROVIDER.into(),
            native: json!({"version": version, "quarantined": quarantined}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

impl Execute for ReleaseQuarantine {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move { self.execute_sync(call.arguments) })
    }
}

fn describe() -> Describe {
    Describe {
        summary: "Quarantine or unquarantine a release version in the updates View to block fleet convergence.".into(),
        use_when: Some(
            "Never directly: invoked after explicit operator approval on toxic-release evidence; read sw://views/updates.".into(),
        ),
        avoid_when: Some("The rollback came from a local host disk or ENOSPC fault rather than a toxic release.".into()),
        prerequisites: vec![Prerequisite {
            name: "rollback or fleet.converge.halted evidence identifies the release version".into(),
            detail: Some("Read sw://views/updates or sw://views/evidence before quarantining.".into()),
        }],
        example: Some(json!({
            "version": "v0.44.1",
            "reason": "Wave 1 gateway health check failed after upgrade",
            "clear": false
        })),
        arguments: sw_kernel::describe::arguments(&[
            ("version", "Release version string to quarantine or clear."),
            ("manifest_digest", "Optional sha256:<64-hex> manifest digest."),
            ("reason", "Operator or triage reason for quarantining this release."),
            ("clear", "When true, lift the quarantine for this version."),
        ]),
        cli: None,
    }
}

pub(crate) fn capability_name() -> Result<CapabilityName, SwdError> {
    CapabilityName::new(ReleaseQuarantine::NAME)
        .map_err(|e| SwdError::Failed(format!("release.quarantine.v1: {e}")))
}

pub(super) fn register(
    composer: &mut sw_core::Composer,
    store: Arc<QuarantineStore>,
    clock: Arc<dyn Clock>,
) -> Result<CapabilityName, SwdError> {
    let bad = |e: &dyn std::fmt::Display| SwdError::Failed(format!("release.quarantine.v1: {e}"));
    let name = capability_name()?;
    let mut decl = CapabilityDecl::new(
        name.clone(),
        SchemaDoc::parse(INPUT_SCHEMA).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT_SCHEMA).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(ReleaseQuarantine { store, clock })),
        sw_core::DAEMON_PROVIDER,
    );
    decl.timeout = SignedDuration::from_secs(10);
    decl.describe = describe();
    decl.publishes = vec![super::VIEW.into(), "operation".into()];
    composer.daemon_capability(decl);
    Ok(name)
}
