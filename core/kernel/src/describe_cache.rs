//! Cached Draft 2020-12 schemas for kernel Operation Intents and O(1) capability selection
//! for `describe::page()`.

use std::collections::HashMap;
use std::sync::OnceLock;

use serde_json::Value;

use crate::bundle::Listed;
use crate::describe::{Described, OperationIntent, described, intent_describe};
use crate::kernel::Core;
use crate::principal::{CapabilityName, Principal};
use crate::registry::SchemaDoc;

pub(super) fn intent_described(
    schema: &SchemaDoc,
    intent: &'static OperationIntent,
) -> Described<'static> {
    Described {
        capability: intent.capability.to_owned(),
        class: crate::state::EffectClass::IdempotentWrite,
        when_busy: crate::state::WhenBusy::Reject,
        restart_limit: 1,
        schema_in: schema.digest(),
        schema_out: schema.digest(),
        instance: None,
        compensates: None,
        describe: intent_describe(intent),
        fixed: &[],
        run: None,
        leases: &[],
        bundle: None,
        origin: None,
    }
}

pub(super) fn cached_intents(
    all: &'static [OperationIntent],
    compile: fn(&OperationIntent) -> Result<SchemaDoc, String>,
) -> &'static [(SchemaDoc, &'static OperationIntent)] {
    static INTENTS: OnceLock<Vec<(SchemaDoc, &'static OperationIntent)>> = OnceLock::new();
    INTENTS.get_or_init(|| {
        all.iter()
            .filter_map(|intent| compile(intent).ok().map(|s| (s, intent)))
            .collect()
    })
}

fn intent_index(
    schemas: &'static [(SchemaDoc, &'static OperationIntent)],
) -> &'static HashMap<&'static str, Vec<usize>> {
    static INDEX: OnceLock<HashMap<&'static str, Vec<usize>>> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut map: HashMap<&'static str, Vec<usize>> = HashMap::new();
        for (idx, (_, intent)) in schemas.iter().enumerate() {
            map.entry(intent.capability).or_default().push(idx);
        }
        map
    })
}

/// Collects every candidate matching `name` across static registry, built-in Operation Intents,
/// run declarations, and module declarations in the exact same order as `describe::page`'s full
/// discovery scan.
pub(super) fn pick_capability<'a>(
    core: &'a Core,
    schemas: &'static [(SchemaDoc, &'static OperationIntent)],
    run: Option<(&'a Principal, &'a crate::delegation::RunRegistry)>,
    name: &str,
) -> (Vec<Described<'a>>, Vec<Listed>) {
    let mut candidates = Vec::new();
    let mut module_holder = Vec::new();
    let cap = CapabilityName::new(name).ok();
    if let Some(cap) = cap.as_ref()
        && let Some(decl) = core.registry.get(cap)
    {
        candidates.push(described(decl, None));
    }
    if let Some(indices) = intent_index(schemas).get(name) {
        for &idx in indices {
            if let Some((schema, intent)) = schemas.get(idx) {
                candidates.push(intent_described(schema, intent));
            }
        }
    }
    if let Some(cap) = cap.as_ref() {
        if let Some((principal, registry)) = run
            && let Some(decl) = registry.decls.get(cap)
        {
            candidates.push(described(decl, Some((principal, registry.generation))));
        }
        module_holder.extend(
            core.modules
                .listed()
                .into_iter()
                .filter(|l| &l.decl.name == cap),
        );
    }
    (candidates, module_holder)
}

pub(super) fn lookup_digest(
    schemas: &'static [(SchemaDoc, &'static OperationIntent)],
    digest: &str,
) -> Option<Value> {
    schemas
        .iter()
        .find(|(doc, _)| doc.digest().to_string() == digest)
        .map(|(doc, _)| doc.value().clone())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use jiff::Timestamp;
    use serde_json::{Map, json};

    use crate::Effect;
    use crate::bundle::{Host, Loaded, Module, ModuleAt};
    use crate::context::ContextId;
    use crate::delegation::RunRegistry;
    use crate::describe::{self, Describe};
    use crate::effect::{EffectCall, EffectFuture, Execute, Receipt};
    use crate::error::EffectError;
    use crate::fold::Budget;
    use crate::id::{IdSource, OperationId, RngIds};
    use crate::kernel::{Kernel, KernelConfig, ViewRequest};
    use crate::policy::{Layer, Policy, Saved};
    use crate::principal::{CapabilityName, Principal};
    use crate::registry::{CapabilityDecl, RegistryBuilder, SchemaDoc};

    #[derive(Debug)]
    struct Noop;

    impl Execute for Noop {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async {
                Ok(Receipt {
                    provider: "parity".into(),
                    native: json!({}),
                    output: Map::new(),
                    summary: "ok".into(),
                    resource_generation: None,
                })
            })
        }
    }

    fn allow_all() -> Policy {
        let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow, when: {principal: '*', action: '*'}, effect: allow}\n";
        Policy {
            layers: vec![
                Layer::shipped("test").expect("shipped"),
                Layer::parse("policy.yaml", yaml).expect("parse"),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new("approvals", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest("{}").expect("evaluator"),
        }
    }

    fn test_decl(name: &str, summary: &str) -> CapabilityDecl {
        let schema = SchemaDoc::parse(
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false}"#,
        )
        .expect("schema");
        let mut decl = CapabilityDecl::new(
            CapabilityName::new(name).expect("cap"),
            schema.clone(),
            schema,
            Effect::RepeatableRead(Arc::new(Noop)),
            "parity",
        );
        decl.describe = Describe {
            summary: summary.into(),
            ..Describe::default()
        };
        decl
    }

    #[test]
    fn exact_capability_lookup_matches_full_discovery_across_all_sources() {
        let shared = "parity.shared.v1";
        let now = Timestamp::UNIX_EPOCH;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ids = RngIds::seeded(7);
        let run_principal = Principal::Agent {
            harness: "test".into(),
            run: "run-1".into(),
        };
        let grant = OperationId::from_parts(now, ids.random());
        let mod_op = OperationId::from_parts(now, ids.random());
        let mut builder = RegistryBuilder::new(1);
        builder
            .register(test_decl(shared, "from static registry"))
            .expect("register static");
        let registry = builder.build().expect("build registry");
        let (mut kernel, _) = Kernel::open(
            &dir.path().join("kernel.sqlite"),
            registry,
            allow_all(),
            KernelConfig::default(),
            Box::new(ids),
            now,
        )
        .expect("open");

        // Add a run declaration sharing the exact same capability name.
        kernel.core.runs.insert(
            run_principal.clone(),
            RunRegistry {
                grant,
                generation: 7,
                decls: BTreeMap::from([(
                    CapabilityName::new(shared).expect("cap"),
                    Arc::new(test_decl(shared, "from run registry")),
                )]),
            },
        );

        // Add a ready module declaration sharing the exact same capability name.
        let cap = CapabilityName::new(shared).expect("cap");
        let loaded = Loaded {
            id: "parity-mod".into(),
            version: "0.1.0".into(),
            digest: sw_digest::digest(r#"{"bundle":"parity-mod","version":"0.1.0"}"#)
                .expect("digest"),
            host: Host::Compiled,
            requires: Vec::new(),
            holds: false,
            renderers: BTreeMap::new(),
            decls: BTreeMap::from([(cap, Arc::new(test_decl(shared, "from module bundle")))]),
        };
        kernel.core.modules.rows.insert(
            (ContextId::default(), "parity-mod".into()),
            Module {
                at: ModuleAt::Ready(loaded),
                last: None,
                attempted_digest: None,
                context: None,
                generation: 1,
                registry: 1,
                operation: mod_op,
                changed_at: now,
                previous: None,
                reason: None,
                detail: None,
                isolation: None,
            },
        );

        let req_all = ViewRequest {
            view: describe::VIEW.into(),
            principal: Some(run_principal),
            delegation: None,
            context: ContextId::default(),
            arguments: BTreeMap::new(),
            budget: Budget::default(),
            offset: 0,
            operation: None,
        };
        let mut filtered_rows = Vec::new();
        let mut offset = 0;
        loop {
            let page_req = ViewRequest {
                offset,
                ..req_all.clone()
            };
            let full_page = describe::page(&kernel.core, &page_req, now).expect("full page");
            let count = full_page.rows.len();
            filtered_rows.extend(full_page.rows.into_iter().filter(|r| {
                r.get("capability").and_then(serde_json::Value::as_str) == Some(shared)
            }));
            if full_page.omissions.continuation.is_none() || count == 0 {
                break;
            }
            offset += count;
        }
        assert_eq!(
            filtered_rows.len(),
            3,
            "expected static + run + module rows"
        );

        let req_exact = ViewRequest {
            arguments: BTreeMap::from([("capability".into(), shared.into())]),
            ..req_all
        };
        let exact_page = describe::page(&kernel.core, &req_exact, now).expect("exact page");
        assert_eq!(
            exact_page.rows, filtered_rows,
            "query.capability must return exact same rows and order as full discovery"
        );
    }
}
