//! Workspace steps outlive the writer lease. Reopen the real log before the
//! next write and inspect both its generation and the actual handed snapshots.
use super::*;

const EDIT: &str = "work.edit.v1";
const OLD: &str = "ws:apple/box#repo";
const EXACT: &str = "ws:host/box#repo";

fn now() -> Timestamp {
    "2026-11-28T10:00:00Z".parse().expect("valid timestamp")
}

fn open(path: &std::path::Path, seed: u64, providers: &[(&str, &str)]) -> Kernel {
    let mut builder = RegistryBuilder::new(1);
    for &(id, kind) in providers {
        builder.machine_instance(id, kind);
    }
    let mut edit = make_workspace_decl(
        EDIT,
        StepHandler::new(None),
        SignedDuration::from_mins(5),
        true,
    );
    edit.reads_snapshots = true;
    builder.register(edit).expect("register the writer");
    Kernel::open(
        path,
        builder.build().expect("build registry"),
        allow_all_policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(seed)),
        now(),
    )
    .expect("open stored kernel")
    .0
}

fn write(kernel: &mut Kernel, workspace: &str, key: &str, prior: &[&str]) {
    let op = kernel
        .submit(
            intent(EDIT, key, None, json!({"workspace":workspace})),
            now(),
        )
        .expect("admit the writer")
        .operation();
    let mut requests = kernel.step(now()).expect("dispatch the edit").effects;
    assert_eq!(requests.len(), 1, "{workspace} got a single writer");
    let request = requests.pop().expect("one request");
    assert_eq!(request.attempt.operation, op);
    let generation = prior.len() as u64;
    assert_eq!(
        request.leases[0].resource.generation, generation,
        "writer advances from the last commit"
    );
    assert_eq!(request.steps.len(), prior.len());
    for (n, (handed, expected)) in request.steps.iter().zip(prior).enumerate() {
        assert_eq!(handed.step.key, *expected);
        assert_eq!(handed.step.generation, n as u64 + 1);
        assert_eq!(handed.snapshot, Some(json!({"key":expected})));
        assert_eq!(handed.workspace, workspace);
    }
    let step = WorkspaceStep {
        key: key.to_owned(),
        workspace: workspace.to_owned(),
        generation: generation + 1,
        touched: vec!["lib.rs".into()],
        snapshot: json!({"key":key}),
    };
    let receipt = Receipt {
        provider: "test".into(),
        native: json!({}),
        output: Map::new(),
        summary: "step".into(),
        resource_generation: Some(step.generation),
    };
    kernel
        .effect_done(
            EffectDone {
                attempt: request.attempt,
                outcome: EffectOutcome::Stepped(Box::new((receipt, step))),
            },
            now(),
        )
        .expect("commit the step");
    assert_eq!(
        kernel
            .operation(op)
            .expect("writer was recorded")
            .state
            .as_str(),
        "succeeded"
    );
    assert!(
        kernel
            .leases()
            .holder(ResourceKind::Workspace, workspace)
            .is_none()
    );
    assert_eq!(kernel.workspace_generation(workspace), generation + 1);
}

#[test]
fn released_legacy_writer_preserves_the_generation_and_snapshots_on_reopen() {
    let dir = tempfile::tempdir().expect("test store");
    let path = dir.path().join("store.db");
    write(&mut open(&path, 10, &[]), OLD, "old", &[]);
    write(
        &mut open(&path, 11, &[("host", "apple")]),
        EXACT,
        "modern",
        &["old"],
    );
    let mut kernel = open(&path, 12, &[("host", "apple"), ("sibling", "apple")]);
    write(&mut kernel, EXACT, "next", &["old", "modern"]);
    write(&mut kernel, "ws:sibling/box#repo", "independent", &[]);
}

#[test]
fn no_writer_receives_a_shadowed_workspace_history() {
    let dir = tempfile::tempdir().expect("test store");
    let path = dir.path().join("store.db");
    write(&mut open(&path, 20, &[]), OLD, "old", &[]);
    let mut kernel = open(&path, 21, &[("host", "apple"), ("apple", "different")]);
    for (key, workspace) in [("shadow", OLD), ("kind", EXACT)] {
        let denial = refused(kernel.submit(
            intent(EDIT, key, None, json!({"workspace":workspace})),
            now(),
        ));
        assert_eq!(denial.reason, reason::SW_LEASE_HELD);
    }
}

#[test]
fn an_exact_workspace_with_a_kind_for_an_id_is_not_inherited_by_its_sibling() {
    let dir = tempfile::tempdir().expect("test store");
    let path = dir.path().join("store.db");
    let providers = [("apple", "apple"), ("host", "apple")];
    write(&mut open(&path, 30, &providers), OLD, "first", &[]);
    let mut kernel = open(&path, 31, &providers);
    write(&mut kernel, EXACT, "other", &[]);
    write(&mut kernel, OLD, "second", &["first"]);
}

#[test]
fn the_old_and_exact_names_queue_for_the_same_writer_after_release() {
    let dir = tempfile::tempdir().expect("test store");
    let path = dir.path().join("store.db");
    write(&mut open(&path, 40, &[]), OLD, "old", &[]);
    let mut kernel = open(&path, 41, &[("host", "apple")]);
    let take = |kernel: &mut Kernel, key: &str, workspace: &str| {
        kernel
            .submit(
                intent(EDIT, key, None, json!({"workspace":workspace})),
                now(),
            )
            .expect("writer admitted")
            .operation()
    };
    let first = take(&mut kernel, "first", OLD);
    let next = take(&mut kernel, "next", EXACT);
    assert_eq!(
        kernel.operation(next).expect("next").state.as_str(),
        "waiting"
    );
    let held = kernel
        .leases()
        .holder(ResourceKind::Workspace, EXACT)
        .expect("one writer");
    assert_eq!(held.holder, first);
    assert_eq!(held.resource.id, EXACT);
    assert_eq!(held.resource.generation, 1);
}

#[test]
fn two_independent_first_steps_cannot_be_joined_after_rollback() {
    let dir = tempfile::tempdir().expect("test store");
    let path = dir.path().join("store.db");
    let config = [("host", "apple")];
    write(&mut open(&path, 50, &config), EXACT, "modern", &[]);
    write(&mut open(&path, 51, &[]), OLD, "rolled-back", &[]);
    let mut kernel = open(&path, 52, &config);
    let denial = refused(kernel.submit(
        intent(EDIT, "unsafe", None, json!({"workspace":EXACT})),
        now(),
    ));
    assert_eq!(denial.reason, reason::SW_LEASE_HELD);
}
