//! The access family's declaration snapshot, beside its schema snapshot: every member of each
//! capability's declaration in forge-verb's stable printed form, so a changed timeout, Lease,
//! flag, resource or schedule is a reviewed diff. `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p
//! forge-family-access --test declarations` rewrites it; a conversion never does.
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_compute::{ProcessError, SecretReader};
use sw_core::Composer;
use sw_family_access::{Access, Destinations, Settings, register};
use sw_kernel::{EffectFuture, MachineNames, ResourceAt};

const BLESS: &str = "SOMEWHERE_SCHEMA_BLESS";

#[derive(Debug)]
struct NoSecrets;

impl SecretReader for NoSecrets {
    fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        let program = name.to_owned();
        Box::pin(async move {
            Err(ProcessError::Spawn {
                program,
                message: "no secrets here".into(),
            })
        })
    }
}

/// Machines named as the machines View names them: a bare name takes the docker kind.
struct Named;

impl MachineNames for Named {
    fn machine(&self, name: &str) -> String {
        if name.contains('/') {
            name.to_owned()
        } else {
            format!("docker/{name}")
        }
    }
}

/// What a derived resource and Lease answer for some arguments: the snapshot prints only
/// that a derivation is there, so this records what it derives.
fn derived(decl: &sw_kernel::CapabilityDecl) -> Value {
    let cases = [
        json!({"machine": "a", "destination": "gitlab"}),
        json!({"machine": "docker/a", "destination": "gitlab"}),
        json!({"principal": "bundle:acme@ab", "destination": "cloud"}),
        json!({"principal": "bundle:acme@ab", "machine": "a", "destination": "cloud"}),
        json!({"machine": "a"}),
        json!({"destination": "gitlab"}),
        json!({"machine": 1, "destination": "gitlab"}),
    ];
    let resource = match &decl.resource {
        Some(ResourceAt::Derived(derive)) => cases
            .iter()
            .map(|args| json!((derive.0)(args, &Named)))
            .collect(),
        other => vec![json!(format!("{other:?}"))],
    };
    let leases: Vec<Value> = decl
        .leases
        .iter()
        .map(|lease| match &lease.on {
            sw_kernel::LeaseOn::Derived(derive) => Value::Array(
                cases
                    .iter()
                    .map(|args| json!((derive.0)(args, &Named)))
                    .collect(),
            ),
            other => json!(format!("{other:?}")),
        })
        .collect();
    json!({"resource": resource, "leases": leases})
}

/// The argument cases each derivation is asked about, by name: a member missing, a member of
/// the wrong type, every member, none, odd strings, mixed case and surrounding spaces, so a
/// derivation changed to lower case or to trim fails.
fn cases() -> Vec<(&'static str, Value)> {
    vec![
        ("machine", json!({"machine": "a", "destination": "gitlab"})),
        (
            "machine qualified",
            json!({"machine": "docker/a", "destination": "gitlab"}),
        ),
        (
            "principal",
            json!({"principal": "bundle:acme@ab", "destination": "cloud"}),
        ),
        (
            "both",
            json!({"principal": "bundle:acme@ab", "machine": "a", "destination": "cloud"}),
        ),
        ("machine only", json!({"machine": "a"})),
        ("principal only", json!({"principal": "bundle:acme@ab"})),
        ("destination only", json!({"destination": "gitlab"})),
        ("neither", json!({})),
        (
            "machine a number",
            json!({"machine": 1, "destination": "gitlab"}),
        ),
        (
            "destination a number",
            json!({"machine": "a", "destination": 1}),
        ),
        (
            "principal null",
            json!({"principal": null, "machine": "a", "destination": "gitlab"}),
        ),
        (
            "machine empty",
            json!({"machine": "", "destination": "gitlab"}),
        ),
        (
            "destination empty",
            json!({"machine": "a", "destination": ""}),
        ),
        (
            "odd",
            json!({"machine": "a/b c#:%20", "destination": "x y/z"}),
        ),
        (
            "mixed case",
            json!({"machine": "Docker/Int-1", "destination": "GitLab"}),
        ),
        (
            "spaced",
            json!({"machine": "  a\t", "destination": " gitlab "}),
        ),
        (
            "principal mixed case and spaced",
            json!({"principal": " Bundle:Acme@AB ", "destination": "Cloud"}),
        ),
        ("null", json!(null)),
        ("array", json!(["a", "gitlab"])),
    ]
}

#[test]
fn every_declaration_is_the_snapshot_committed() {
    let access = Arc::new(Access::new(
        Destinations::default(),
        Arc::new(NoSecrets),
        Arc::new(|| jiff::Timestamp::UNIX_EPOCH),
    ));
    let mut composer = Composer::new();
    register(&mut composer, Settings { follow: true }, access).expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let mut rows: Vec<Value> = composition
        .registry
        .decls()
        .filter(|d| d.name.as_str().starts_with("access."))
        .map(|d| {
            let mut row = sw_verb::snapshot::declaration(d);
            row["derived"] = derived(d);
            if let Some(derived) = sw_verb::snapshot::derivations(d, &cases(), &Named) {
                row["derivations"] = derived;
            }
            row
        })
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let mut text = serde_json::to_string_pretty(&rows).expect("the snapshot");
    text.push('\n');
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/declarations.json");
    if std::env::var(BLESS).is_ok_and(|v| v == "1") {
        std::fs::write(&path, &text).expect("the snapshot is written");
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == text,
        "the access family's declarations differ from tests/declarations.json. Keep them as \
         they were; a meant change is the owner's, after which `{BLESS}=1 cargo test -p \
         forge-family-access --test declarations` rewrites the snapshot.\nnow:\n{text}"
    );
}
