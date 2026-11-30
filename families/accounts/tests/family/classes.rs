//! The accounts family's class laws (development-loop-plan.md, "Phase 6", item F): every
//! registered verb is checked against the effect class its type declares, in the world the
//! family's failures table builds: a scripted process runner standing for 1Password, the AWS
//! credentials file, gcloud and the guests' merge, a scripted web and an environment in
//! memory. The handlers are called directly, through `interact` as the driver calls them; a
//! login that asks a person is answered once, as answered, and a secret the set asks for is
//! delivered once.
//!
//! The world is observed as the 1Password item the store keeps and the set of inputs the
//! guests' merge was given, the two things the family writes.

use crate::idle;
use crate::world;

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sw_verb::laws::{self, Case, Row, Table};
use world::{Gcloud, Merge, World, composition, locked, reply};

struct Observed(Arc<World>);

impl laws::World for Observed {
    async fn observe(&self) -> Value {
        json!({
            "item": *locked(&self.0.item),
            "merged": *locked(&self.0.merged),
            "secrets": *locked(&self.0.secrets_file),
        })
    }

    /// What the person does when a login asks: logs in, so the session is valid, or signs
    /// gcloud in.
    async fn answer(&self, decl: &sw_kernel::CapabilityDecl) {
        match decl.name.as_str() {
            "aws.login.v1" => *locked(&self.0.expiration) = Some("2026-11-17T12:00:00Z".into()),
            "gcloud.login.v1" => *locked(&self.0.gcloud) = Gcloud::SignedIn,
            _ => {}
        }
    }
}

#[tokio::test]
async fn every_registered_verb_keeps_its_class() {
    let world = Arc::new(World {
        expiration: Mutex::new(Some("2026-11-17T08:00:00Z".into())),
        gcloud: Mutex::new(Gcloud::SignedOut),
        store_writes: Mutex::new(true),
        merge: Mutex::new(Merge::Succeeds),
        keys: Mutex::new(["ASIACLASSES", "classes-secret-key", "classes-session-token"]),
        store_echoes: Mutex::new(false),
        store_keeps: Mutex::new(true),
        item: Mutex::new(None),
        environment_token: Mutex::new(true),
        merged: Mutex::default(),
        shell_profiles: Mutex::new(std::collections::BTreeMap::from([(
            ".zshenv".into(),
            "export GITLAB_ACCESS_TOKEN=glpat-classes\n".into(),
        )])),
        secrets_file: Mutex::new(None),
    });
    let full = composition(&world, Some("gate"), Some("example@example.com"), true);
    let decls: Vec<_> = full.registry.decls().collect();
    let observed = Observed(world.clone());
    let answered = reply(true, None);
    let delivered = reply(true, Some("glpat-classes-once"));
    // Each row in its world: the logins with the session expired and gcloud signed out, so
    // each asks and is answered; the rest with the session valid.
    let logins = [
        (
            "aws.login.v1",
            Row::Read(vec![Case::new(json!({})).reply(answered.clone())]),
        ),
        (
            "gcloud.login.v1",
            Row::Read(vec![Case::new(json!({})).reply(answered)]),
        ),
    ];
    let rows = [
        ("accounts.observe.v1", Row::Read(vec![Case::new(json!({}))])),
        ("aws.session.observe.v1", Row::Read(vec![Case::new(json!({}))])),
        (
            "accounts.set.v1",
            Row::Write(vec![
                Case::new(json!({"account": "gitlab", "values": {"url": "https://gitlab.example.com"}})),
                Case::new(json!({"account": "gitlab", "values": {"url": "https://gitlab.example.com"}, "secret": "token"}))
                    .reply(delivered),
            ]),
        ),
        ("aws.sync.v1", Row::Write(vec![Case::new(json!({"machine": "int-9313"}))])),
        ("secrets.check.v1", Row::Read(vec![Case::new(json!({}))])),
        ("secrets.sync.v1", Row::Write(vec![Case::new(json!({}))])),
    ];
    // The verbs the golden declarations test reads.
    let registered = idle::composition();
    let mut table = Table::new(
        "family-accounts",
        registered
            .registry
            .decls()
            .map(|d| d.name.as_str())
            .filter(|n| idle::ours(n)),
        logins.iter().chain(&rows).map(|(n, _)| *n),
    );
    let decl = |name: &str| decls.iter().find(|d| d.name.as_str() == name).copied();
    for (name, row) in &logins {
        if let Some(decl) = decl(name) {
            table.check(&observed, decl, row).await;
        }
    }
    *locked(&world.expiration) = Some("2026-11-17T12:00:00Z".into());
    *locked(&world.gcloud) = Gcloud::SignedIn;
    for (name, row) in &rows {
        if let Some(decl) = decl(name) {
            table.check(&observed, decl, row).await;
        }
    }
    // The writes reached the world, so their laws compared something.
    assert!(locked(&world.item).is_some(), "the set kept no item");
    assert!(!locked(&world.merged).is_empty(), "the sync merged nothing");
    match table.finish() {
        Ok(report) => eprintln!("{report}"),
        Err(failure) => panic!("{failure}"),
    }
}
