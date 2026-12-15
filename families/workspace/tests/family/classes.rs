//! The workspace family's class laws (development-loop-plan.md, "Phase 6", item F): every
//! registered verb has a row of its class. The writers are non-replayable, whose law is the
//! type's: the kernel never runs one again, `Effect::NonReplayable` holds no lookup, and a
//! draft of one cannot be given interrupted histories. The three file reads run over the
//! composition's workspace calls, which hold no files, so the world observes nothing.

use crate::common;

use std::sync::Arc;

use serde_json::{Value, json};
use sw_verb::laws::{self, Case, Row, Table};

struct World;

impl laws::World for World {
    async fn observe(&self) -> Value {
        Value::Null
    }
}

fn rows() -> Vec<(&'static str, Row)> {
    let scope = |more: Value| {
        let mut args = json!({"machine": "local/int-9313", "repository": "app"});
        if let (Some(args), Some(more)) = (args.as_object_mut(), more.as_object()) {
            args.extend(more.clone());
        }
        args
    };
    vec![
        ("workspace.combine.v1", Row::NonReplayable),
        ("workspace.edit.v1", Row::NonReplayable),
        ("workspace.revert.v1", Row::NonReplayable),
        ("workspace.patch.v1", Row::NonReplayable),
        ("workspace.run.v1", Row::NonReplayable),
        ("workspace.eval.v1", Row::NonReplayable),
        ("workspace.sync.v1", Row::NonReplayable),
        (
            "workspace.sync.plan.v1",
            Row::Read(vec![
                Case::new(json!({
                    "machine": "local/int-9313",
                    "local_root": "relative-refused"
                }))
                .refuses("relative local_root is refused deterministically without touching disk"),
            ]),
        ),
        (
            "workspace.read.v1",
            Row::Read(vec![Case::new(scope(
                json!({"items": [{"path": "src/a.txt"}]}),
            ))]),
        ),
        (
            "workspace.search.v1",
            Row::Read(vec![Case::new(scope(json!({"pattern": "a"})))]),
        ),
        (
            "workspace.list.v1",
            Row::Read(vec![Case::new(scope(json!({"path": "src"})))]),
        ),
        (
            "workspace.outline.v1",
            Row::Read(vec![Case::new(scope(json!({"path": "src"})))]),
        ),
        (
            "workspace.capsule.v1",
            Row::Read(vec![Case::new(scope(json!({})))]),
        ),
        (
            "workspace.git.observe.v1",
            Row::Read(vec![Case::new(json!({}))]),
        ),
        (
            "workspace.git.poll.v1",
            Row::Read(vec![Case::new(json!({}))]),
        ),
    ]
}

#[tokio::test]
async fn every_registered_verb_keeps_its_class() {
    let composition = common::composition(Arc::default());
    let bare = sw_core::Composer::new()
        .compose(1)
        .expect("the kernel's composition");
    let kernel: std::collections::BTreeSet<&str> =
        bare.registry.decls().map(|d| d.name.as_str()).collect();
    let decls: Vec<_> = composition
        .registry
        .decls()
        // The family's verbs: every one registered but the kernel's own.
        .filter(|d| !kernel.contains(d.name.as_str()))
        .collect();
    let rows = rows();
    let mut table = Table::new(
        "family-workspace",
        decls.iter().map(|d| d.name.as_str()),
        rows.iter().map(|(n, _)| *n),
    );
    for (name, row) in &rows {
        if let Some(decl) = decls.iter().find(|d| d.name.as_str() == *name) {
            table.check(&World, decl, row).await;
        }
    }
    match table.finish() {
        Ok(report) => eprintln!("{report}"),
        Err(failure) => panic!("{failure}"),
    }
}
