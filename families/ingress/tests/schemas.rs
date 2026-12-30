//! The ingress family's schema snapshot: for each capability its name, effect class, both
//! schema digests, and both documents in canonical form as the registry holds them.
//! `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p sw-family-ingress --test schemas` rewrites the
//! snapshot when an intentional wire change is made.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: blessing the checked-in schema snapshot writes a test fixture file"
)]

use std::sync::Arc;

use serde_json::Value;
use sw_compose::FamilyRegistrar;
use sw_family_ingress::{
    IngressError, IngressRuntime, IngressSnapshot, PinOutcome, Settings, UnpinOutcome,
    register_with_personas,
};
use sw_kernel_types::EffectFuture;

struct NoRuntime;

impl IngressRuntime for NoRuntime {
    fn observe(&self, _reread: bool) -> EffectFuture<'_, Result<IngressSnapshot, IngressError>> {
        Box::pin(async { Err(IngressError::Unavailable("no runtime".into())) })
    }

    fn pin(
        &self,
        _machine: &str,
        _port: u16,
        _force: bool,
    ) -> EffectFuture<'_, Result<PinOutcome, IngressError>> {
        Box::pin(async { Err(IngressError::Unavailable("no runtime".into())) })
    }

    fn unpin(&self, _port: u16) -> EffectFuture<'_, Result<UnpinOutcome, IngressError>> {
        Box::pin(async { Err(IngressError::Unavailable("no runtime".into())) })
    }
}

fn listed() -> Value {
    let mut composer = FamilyRegistrar::new();
    register_with_personas(
        &mut composer,
        Settings { follow: true },
        Arc::new(NoRuntime),
    )
    .expect("family registers");
    let registered = composer.into_registered();
    let mut rows: Vec<Value> = registered
        .capabilities
        .iter()
        .filter(|d| d.name.as_str().starts_with("ingress."))
        .map(|d| sw_verb::snapshot::schema(d).expect("schema row"))
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(rows)
}

#[test]
fn every_schema_digest_is_the_snapshot_committed() {
    let mut text = serde_json::to_string_pretty(&listed()).expect("snapshot json");
    text.push('\n');
    sw_golden::bless_or_compare(
        env!("CARGO_MANIFEST_DIR"),
        "tests/schemas.json",
        &text,
        "the ingress family's schemas",
    );
}
