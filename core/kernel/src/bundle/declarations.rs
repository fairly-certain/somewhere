//! Registration and descriptions for the kernel's module lifecycle capabilities.

use jiff::SignedDuration;
use serde_json::json;

use super::{DRAIN, ModuleHandlers, START, STOP, UNINSTALL};
use crate::effect::Effect;
use crate::lease::{Mode, ResourceKind};
use crate::principal::CapabilityName;
use crate::registry::{CapabilityDecl, LeaseDecl, RegistryError, SchemaDoc};

const LIFECYCLE_INPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["bundle"],"additionalProperties":false,"properties":{"bundle":{"type":"string","pattern":"^[a-z][a-z0-9-]*$"},"digest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},"failure":{"type":"object","required":["start","reason","detail"],"additionalProperties":false,"properties":{"start":{"type":"string"},"reason":{"type":"string"},"detail":{"type":"string"}}}}}"#;

const LIFECYCLE_OUTPUT: &str = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["module"],"properties":{"module":{"type":"object","required":["bundle","state"],"properties":{"bundle":{"type":"string"},"version":{"type":"string"},"digest":{"type":"string"},"state":{"type":"string"},"host":{"type":"string"},"isolation":{"type":"object"},"detail":{"type":"string"}}}}}"#;

/// The four lifecycle capabilities over `handlers`: idempotent writes that the kernel runs
/// on the `extensions` bulkhead, each waiting on its module's workflow Lease, so two changes
/// to one module run one after the other.
pub(crate) fn capabilities(
    handlers: &ModuleHandlers,
) -> Result<Vec<CapabilityDecl>, RegistryError> {
    let input = SchemaDoc::parse(LIFECYCLE_INPUT)?;
    let output = SchemaDoc::parse(LIFECYCLE_OUTPUT)?;
    let described =
        |summary: &str, use_when: &str, (name, detail): (&str, &str)| crate::describe::Describe {
            summary: summary.into(),
            use_when: Some(use_when.into()),
            prerequisites: vec![crate::describe::Prerequisite {
                name: name.into(),
                detail: Some(detail.into()),
            }],
            example: Some(json!({"bundle": "sw-test-connector"})),
            arguments: crate::describe::arguments(&[
                ("bundle", "The bundle's ID, as the modules View lists it."),
                (
                    "digest",
                    "For a start: the Generation to start; the only one installed when absent.",
                ),
                (
                    "failure",
                    "The daemon's own: why a supervised process ended. Never send it.",
                ),
            ]),
            ..Default::default()
        };
    [
        (
            START,
            &handlers.start,
            "Start a bundle's module: resolve, start its host and register its capabilities.",
            "A bundle is installed and its capabilities are needed. The daemon's own.",
            (
                "an available generation with ready dependencies",
                "Start the modules that provide its required capabilities first. Supply the digest if the daemon cannot select a single generation.",
            ),
        ),
        (
            DRAIN,
            &handlers.drain,
            "Drain a module: refuse new Intents while its Operations in flight finish.",
            "A module must go without failing its work in flight. The daemon's own.",
            (
                "a ready or draining module",
                "Check the bundle ID and state with `sw mcp read modules`.",
            ),
        ),
        (
            STOP,
            &handlers.stop,
            "Stop a module: release its host once nothing in flight needs it.",
            "A module was drained. The daemon's own.",
            (
                "a ready or draining module with no work in flight",
                "Check `sw mcp read modules` and let Operations using the module's capabilities finish before stopping it.",
            ),
        ),
        (
            UNINSTALL,
            &handlers.uninstall,
            "Unload a module's registrations once nothing in flight retains them.",
            "A module is no longer wanted. The daemon's own.",
            (
                "a known module",
                "Check `sw mcp read modules` and let any Operations retaining the loaded generation finish before uninstalling it.",
            ),
        ),
    ]
    .into_iter()
    .map(|(name, handler, summary, use_when, prerequisite)| {
        let name = CapabilityName::new(name).map_err(|e| RegistryError::Schema(e.to_string()))?;
        let mut decl = CapabilityDecl::new(
            name,
            input.clone(),
            output.clone(),
            Effect::IdempotentWrite(handler.clone()),
            "extensions",
        );
        decl.leases = vec![
            LeaseDecl::member(
                ResourceKind::Workflow,
                Mode::ExclusiveWrite,
                "/bundle",
                SignedDuration::from_mins(10),
            )
            .naming("the module")
            .waiting(),
        ];
        decl.timeout = SignedDuration::from_mins(2);
        decl.describe = described(summary, use_when, prerequisite);
        Ok(decl)
    })
    .collect()
}
