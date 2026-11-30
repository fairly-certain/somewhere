//! The access family's class laws (development-loop-plan.md, "Phase 6", item F): every
//! registered verb is checked against the effect class its type declares, in the world the
//! family's failures table builds: the broker over its destinations and a fake secret store,
//! with two machines that have channels, on the manual clock. The handlers are called
//! directly, as the driver calls them.
//!
//! The world is observed as the broker's rows, the ones `access.observe.v1` reads: each
//! grant's standing and usage and each principal's refusals; and the `access` View as the
//! kernel folds it from each grant's and revoke's receipt, keyed by the grant, which holds a
//! grant whole: its methods, paths and channel. The broker keeps those in state the family
//! does not show, so its receipt, folded as the kernel folds it, is where they are seen.

use crate::world;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::Composer;
use sw_family_access::{Access, Settings, register};
use sw_kernel::{CapabilityDecl, EffectError, Interacted};
use sw_verb::laws::{self, Case, Row, Table};
use world::{Secrets, destinations};

struct World {
    access: Arc<Access>,
    /// The `access` View's grant rows, by key, as the kernel folds each receipt's `grants`.
    view: Mutex<BTreeMap<String, Value>>,
}

impl laws::World for World {
    async fn observe(&self) -> Value {
        let view = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        json!({"rows": self.access.rows(), "view": *view})
    }

    async fn run(&self, decl: &CapabilityDecl, case: &Case) -> Result<Interacted, EffectError> {
        let answer = laws::drive(self, decl, case).await;
        if let Ok(Interacted::Done(receipt)) = &answer {
            let rows = receipt.output.get("grants").and_then(Value::as_array);
            let mut view = self.view.lock().unwrap_or_else(PoisonError::into_inner);
            for row in rows.into_iter().flatten() {
                if let Some(key) = row.get("key").and_then(Value::as_str) {
                    view.insert(key.to_owned(), row.clone());
                }
            }
        }
        answer
    }
}

fn rows() -> Vec<(&'static str, Row)> {
    vec![
        (
            "access.grant.v1",
            Row::Write(vec![Case::new(
                json!({"machine": "a", "destination": "gitlab", "methods": ["get"]}),
            )]),
        ),
        (
            "access.revoke.v1",
            Row::Write(vec![Case::new(
                json!({"machine": "b", "destination": "gitlab"}),
            )]),
        ),
        ("access.observe.v1", Row::Read(vec![Case::new(json!({}))])),
    ]
}

#[tokio::test]
async fn every_registered_verb_keeps_its_class() {
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let access = Arc::new(Access::new(
        destinations(),
        Arc::new(Secrets::default()),
        Arc::new(move || clock.now()),
    ));
    let mut composer = Composer::new();
    register(&mut composer, Settings { follow: false }, access.clone())
        .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    // The family's verbs: every one registered but the kernel's own.
    let bare = Composer::new()
        .compose(1)
        .expect("the kernel's composition");
    let kernel: std::collections::BTreeSet<&str> =
        bare.registry.decls().map(|d| d.name.as_str()).collect();
    access.machines(BTreeMap::from([
        ("machine:docker/a".to_owned(), "/ch/a1".to_owned()),
        ("machine:docker/b".to_owned(), "/ch/b1".to_owned()),
    ]));
    access.opened("machine:docker/a", "e1");
    access.load(&[]);
    let world = World {
        access,
        view: Mutex::default(),
    };

    let decls: Vec<_> = composition
        .registry
        .decls()
        .filter(|d| !kernel.contains(d.name.as_str()))
        .collect();
    let rows = rows();
    let mut table = Table::new(
        "family-access",
        decls.iter().map(|d| d.name.as_str()),
        rows.iter().map(|(n, _)| *n),
    );
    for (name, row) in &rows {
        if let Some(decl) = decls.iter().find(|d| d.name.as_str() == *name) {
            table.check(&world, decl, row).await;
        }
    }
    match table.finish() {
        Ok(report) => eprintln!("{report}"),
        Err(failure) => panic!("{failure}"),
    }
}
