//! Genuine `sw_conditions::ConditionRow` projection for failed modules and boot-rejected
//! bundle installs (Phase 4 / I4), with strict Context tenant opacity.

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sw_conditions::{
    Condition, ConditionEvidence, ConditionObserver, ConditionRow, DEFAULT_SCOPE, Holds, READY_V1,
    condition_digest,
};
use sw_kernel::ContextId;
use sw_kernel::bundle::BundleFailure;

/// Builds a configured [`crate::readiness::Live`] for `swd::serve`.
pub(crate) fn for_serve(
    store_path: &std::path::Path,
    memory: &crate::memory::MemoryMonitor,
    extensions: &Option<sw_extensions::Extensions>,
    daemon: &sw_core::Daemon,
) -> crate::readiness::Live {
    crate::readiness::Live {
        store: crate::readiness::Store {
            path: store_path.to_path_buf(),
            gauge: crate::space::cached_gauge(),
        },
        memory: Some(memory.clone()),
        modules: extensions
            .as_ref()
            .map(|e| (e.clone(), daemon.info().id.to_string())),
    }
}

impl crate::readiness::Live {
    /// Attaches live module extension inventory so [`sw_transport::Readiness::module_conditions`]
    /// projects genuine failed-module `ConditionRow`s.
    pub fn with_extensions(
        mut self,
        extensions: sw_extensions::Extensions,
        daemon_id: String,
    ) -> Self {
        self.modules = Some((extensions, daemon_id));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_memory(mut self, memory: crate::memory::MemoryMonitor) -> Self {
        self.memory = Some(memory);
        self
    }
}

/// Projects `extensions`'s failed modules into `ConditionRow` JSON values for `Live`.
pub(crate) fn live_conditions(
    daemon_id: &str,
    extensions: Option<&sw_extensions::Extensions>,
    context: &ContextId,
    all_contexts: bool,
    now: Timestamp,
) -> Vec<Value> {
    let Some(ext) = extensions else {
        return Vec::new();
    };
    project_module_conditions(
        daemon_id,
        &ext.module_failures(),
        context,
        all_contexts,
        now,
    )
}

/// Projects `failures` into genuine `sw_conditions::ConditionRow` JSON values visible to
/// `context` (or all contexts when `all_contexts` is true). Context B failures are never
/// returned to Context A.
pub(crate) fn project_module_conditions(
    daemon_id: &str,
    failures: &[BundleFailure],
    context: &ContextId,
    all_contexts: bool,
    now: Timestamp,
) -> Vec<Value> {
    let mut out = Vec::new();
    for f in failures {
        let visible = all_contexts
            || match &f.context {
                None => true,
                Some(ctx) => ctx == context,
            };
        if !visible {
            continue;
        }
        let scope = f
            .context
            .as_ref()
            .map(ContextId::as_str)
            .unwrap_or(DEFAULT_SCOPE);
        if let Some(row) = build_condition_row(daemon_id, f, scope, now)
            && let Ok(val) = serde_json::to_value(row)
        {
            out.push(val);
        }
    }
    out
}

pub(crate) fn build_condition_row(
    daemon_id: &str,
    failure: &BundleFailure,
    scope: &str,
    now: Timestamp,
) -> Option<ConditionRow> {
    let arguments = BTreeMap::from([
        (
            "subject".into(),
            json!(format!("module:{}", failure.bundle)),
        ),
        ("bundle".into(), json!(failure.bundle)),
        ("reason".into(), json!(failure.reason.as_str())),
    ]);
    let digest = condition_digest(READY_V1, &arguments, scope).ok()?;
    let fault_signature = fault_signature_of(&failure.bundle, scope, failure.reason.as_str());
    let mut selector = format!(
        "bundle={} reason={} attempts={} fault_signature={fault_signature}",
        failure.bundle,
        failure.reason.as_str(),
        failure.attempts
    );
    if let Some(attempted) = &failure.attempted_digest {
        selector.push_str(&format!(" attempted_digest={attempted}"));
    }
    if let Some(rev) = &failure.input_revision {
        selector.push_str(&format!(" input_revision={rev}"));
    }
    Some(ConditionRow {
        scope: scope.to_owned(),
        condition: Condition {
            condition_type: READY_V1.into(),
            arguments,
            digest,
            scope: scope.to_owned(),
        },
        holds: Holds::False,
        observer: ConditionObserver {
            daemon: daemon_id.to_owned(),
            operation: sw_kernel::bundle::START.into(),
            kind: "module".into(),
            instance: failure.bundle.clone(),
        },
        observed_generation: u64::from(failure.attempts),
        at: now,
        stale_at: now.checked_add(SignedDuration::from_secs(300)).ok(),
        evidence: vec![ConditionEvidence {
            kind: "module-failure".into(),
            selector,
            summary: failure.detail.clone(),
        }],
        access: None,
    })
}

fn fault_signature_of(bundle: &str, scope: &str, reason: &str) -> String {
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut h = Sha256::new();
    h.update(bundle.as_bytes());
    h.update(b"\0");
    h.update(scope.as_bytes());
    h.update(b"\0");
    h.update(reason.as_bytes());
    let d = h.finalize();
    format!(
        "sha256:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

#[cfg(test)]
mod tests {
    use sw_kernel::Reason;

    use super::*;

    #[test]
    fn module_conditions_respect_context_opacity_and_emit_valid_condition_rows() {
        let now: Timestamp = "2026-12-08T10:00:00Z".parse().expect("ts");
        let ctx_a: ContextId = "ctx-a".parse().expect("ctx-a");
        let ctx_b: ContextId = "ctx-b".parse().expect("ctx-b");
        let failures = vec![BundleFailure {
            bundle: "pack-b".into(),
            context: Some(ctx_b.clone()),
            attempted_digest: Some(format!("sha256:{}", "a".repeat(64))),
            running_digest: None,
            input_revision: Some("sha256:rev1".into()),
            reason: Reason::new("SW_EXTENSION_DIGEST"),
            detail: "executable digest mismatch".into(),
            since: now,
            attempts: 1,
        }];

        let rows_a = project_module_conditions("dmn_test", &failures, &ctx_a, false, now);
        assert!(
            rows_a.is_empty(),
            "Context A must not see Context B module failures"
        );

        let rows_b = project_module_conditions("dmn_test", &failures, &ctx_b, false, now);
        assert_eq!(rows_b.len(), 1);
        let parsed: ConditionRow = serde_json::from_value(rows_b[0].clone()).expect("ConditionRow");
        assert_eq!(parsed.holds, Holds::False);
        assert_eq!(parsed.scope, "ctx-b");
        assert_eq!(parsed.condition.condition_type, READY_V1);
        assert_eq!(parsed.observer.kind, "module");
        assert_eq!(parsed.observer.instance, "pack-b");
        assert_eq!(parsed.observed_generation, 1);
        assert!(
            parsed.evidence[0]
                .selector
                .contains("fault_signature=sha256:")
        );
        assert!(parsed.evidence[0].selector.contains("SW_EXTENSION_DIGEST"));
    }
}
