use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::workspace_fs::{
    ExecStep, ReadItem, ReadRequest, SearchRequest, WarmExecRequest, WorkspaceFsReply,
};
use sw_compute::{ProviderError, RunDir, RunRequest, reason};

use crate::HostdirRegistry;
use crate::tests_hardening::{build_instance, test_op};

#[test]
fn seed_idempotency_and_generation_scoped_route_clearing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");

    let reg = HostdirRegistry::open_with_service_state_dir(state.clone(), tmp.path().join("svc"))
        .expect("open");
    let e1 = reg
        .ensure_seed("app", &repo, Some("local".into()), &["web 3000".into()])
        .expect("seed 1");
    assert_eq!(e1.generation, 1);
    let r1 = e1.routes_file.clone().expect("r1");
    assert!(r1.file_name().unwrap().to_string_lossy().ends_with(".g1"));

    // Identical seed with non-empty routes preserves generation == 1.
    let e1_again = reg
        .ensure_seed("app", &repo, Some("local".into()), &["web 3000".into()])
        .expect("seed again");
    assert_eq!(e1_again.generation, 1);
    assert_eq!(e1_again.routes_file.as_deref(), Some(r1.as_path()));

    // Updating routes writes .g2 and retires .g1.
    let e2 = reg
        .enroll(
            "app",
            &repo,
            Some("local".into()),
            &["api 8080 host=localhost".into()],
        )
        .expect("enroll 2");
    assert_eq!(e2.generation, 2);
    let r2 = e2.routes_file.clone().expect("r2");
    assert!(r2.file_name().unwrap().to_string_lossy().ends_with(".g2"));
    assert!(r2.exists());
    assert!(!r1.exists());

    // Re-enrolling with empty routes explicitly clears route file.
    let e3 = reg
        .enroll("app", &repo, Some("local".into()), &[])
        .expect("enroll empty routes");
    assert_eq!(e3.generation, 3);
    assert!(e3.routes_file.is_none());
    assert!(reg.routes_file("app").is_none());
    assert!(!r2.exists());
}

#[test]
fn route_validation_enforces_canonical_grammar_and_no_double_dash() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let reg =
        HostdirRegistry::open_with_service_state_dir(state, tmp.path().join("svc")).expect("open");
    for bad in [
        vec!["/ -> 127.0.0.1:8080".to_owned()],
        vec!["web 80".to_owned()],
        vec!["web 70000".to_owned()],
        vec!["a--b 3000".to_owned()],
        vec!["Upper 3000".to_owned()],
        vec!["web 3000".to_owned(), "web 4000".to_owned()],
        (0..33).map(|i| format!("svc{i} {}", 3000 + i)).collect(),
    ] {
        let err = reg
            .enroll("app", &repo, None, &bad)
            .expect_err("bad routes");
        assert!(
            matches!(err, ProviderError::Refused(ref r) if r.reason == reason::SW_PROVIDER_CONFIGURATION),
            "expected config refusal for {bad:?}, got {err:?}"
        );
    }

    let ok = reg
        .enroll(
            "app",
            &repo,
            None,
            &[
                "# comment".into(),
                "".into(),
                "web 3000".into(),
                "api 8080 host=localhost".into(),
            ],
        )
        .expect("valid routes");
    assert!(ok.routes_file.is_some());
}

#[tokio::test]
async fn exec_refuses_streaming_io_and_warm_exec_enforces_batch_timeout() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");

    let reg =
        HostdirRegistry::open_with_service_state_dir(state, tmp.path().join("svc")).expect("open");
    reg.enroll("box1", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg, json!({}));
    let exec = inst.executor.as_ref().expect("exec");
    let fs = inst.workspace_fs.as_ref().expect("fs");
    let op = test_op();

    let marker = repo.join("stream-ran");
    let req = RunRequest::home(
        "box1",
        ["touch", marker.to_str().expect("utf8")],
        SignedDuration::from_secs(5),
    )
    .with_stream();
    let err = exec.run(&op, req).await.expect_err("stream refused");
    assert!(matches!(
        err,
        ProviderError::Refused(ref r) if r.reason == reason::SW_PROVIDER_ACTION_UNSUPPORTED
    ));
    assert!(!marker.exists());

    let step2_marker = repo.join("step2-ran");
    let WorkspaceFsReply::Ok(warm) = fs
        .warm_exec(
            &op,
            WarmExecRequest {
                machine: "box1".into(),
                root: RunDir::Home,
                steps: vec![
                    ExecStep {
                        argv: vec!["sleep".into(), "5".into()],
                        env: BTreeMap::new(),
                        timeout: Some(SignedDuration::from_secs(10)),
                        directory: None,
                    },
                    ExecStep {
                        argv: vec!["touch".into(), step2_marker.to_str().expect("utf8").into()],
                        env: BTreeMap::new(),
                        timeout: None,
                        directory: None,
                    },
                ],
                stop_on_error: Some(false),
                env: BTreeMap::new(),
                step_timeout: None,
                max_output_bytes: None,
                timeout: SignedDuration::from_millis(120),
            },
        )
        .await
        .expect("warm_exec")
    else {
        panic!("expected Ok");
    };
    assert!(!warm.ok);
    assert_eq!(warm.steps.len(), 1);
    assert!(warm.steps[0].timed_out);
    assert!(!step2_marker.exists());
}

#[tokio::test(start_paused = true)]
async fn read_slice_and_search_budget_and_explicit_globs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join(".github/workflows")).expect("gh");
    std::fs::create_dir_all(repo.join(".git/objects")).expect("gitobj");
    std::fs::write(repo.join("lines.txt"), b"one\ntwo\nthree\nfour\n").expect("lines");
    std::fs::write(
        repo.join("bigctx.txt"),
        format!("{}\nneedle\n{}\n", "x".repeat(200), "y".repeat(200)),
    )
    .expect("bigctx");
    std::fs::write(repo.join(".github/workflows/ci.yml"), b"name: needle-ci\n").expect("ci");
    std::fs::write(repo.join(".git/objects/blob"), b"needle-gitobj\n").expect("gitobj");
    std::fs::write(repo.join(".env"), b"SECRET=needle-env\n").expect("env");

    let reg =
        HostdirRegistry::open_with_service_state_dir(state, tmp.path().join("svc")).expect("open");
    reg.enroll("s", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg, json!({}));
    let fs = inst.workspace_fs.as_ref().expect("fs");
    let op = test_op();

    let WorkspaceFsReply::Ok(read) = fs
        .read(
            &op,
            ReadRequest {
                machine: "s".into(),
                root: RunDir::Home,
                items: vec![ReadItem {
                    path: "lines.txt".into(),
                    start_line: Some(2),
                    end_line: Some(3),
                    max_bytes: Some(100),
                    ..ReadItem::default()
                }],
                max_total_bytes: None,
                include_line_numbers: false,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("read")
    else {
        panic!("expected Ok");
    };
    assert_eq!(read.items[0].content, "two\nthree\n");
    assert_eq!(read.items[0].start_line, Some(2));
    assert_eq!(read.items[0].end_line, Some(3));

    // Huge context line must not blow past max_bytes.
    let WorkspaceFsReply::Ok(capped) = fs
        .search(
            &op,
            SearchRequest {
                machine: "s".into(),
                root: RunDir::Home,
                pattern: "needle".into(),
                literal: true,
                case_sensitive: Some(true),
                globs: vec!["bigctx.txt".into()],
                max_matches: None,
                context_lines: Some(1),
                max_bytes: Some(64),
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("capped search")
    else {
        panic!("expected Ok");
    };
    assert!(capped.truncated);
    assert!(capped.matches.is_empty());

    // Without explicit glob, hidden `.github` is skipped.
    let WorkspaceFsReply::Ok(default_s) = fs
        .search(
            &op,
            SearchRequest {
                machine: "s".into(),
                root: RunDir::Home,
                pattern: "needle-".into(),
                literal: true,
                case_sensitive: Some(true),
                globs: vec![],
                max_matches: None,
                context_lines: None,
                max_bytes: None,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("default search")
    else {
        panic!("expected Ok");
    };
    assert!(default_s.matches.is_empty());

    // Explicit `.github/**` glob searches hidden workflow dir.
    let WorkspaceFsReply::Ok(gh_s) = fs
        .search(
            &op,
            SearchRequest {
                machine: "s".into(),
                root: RunDir::Home,
                pattern: "needle-ci".into(),
                literal: true,
                case_sensitive: Some(true),
                globs: vec![".github/**".into()],
                max_matches: None,
                context_lines: None,
                max_bytes: None,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("gh search")
    else {
        panic!("expected Ok");
    };
    assert_eq!(gh_s.matches.len(), 1);
    assert_eq!(gh_s.matches[0].path, ".github/workflows/ci.yml");

    // Security-forbidden `.git/objects` and `.env` remain blocked even with explicit globs.
    let WorkspaceFsReply::Ok(sec_s) = fs
        .search(
            &op,
            SearchRequest {
                machine: "s".into(),
                root: RunDir::Home,
                pattern: "needle-".into(),
                literal: true,
                case_sensitive: Some(true),
                globs: vec![".git/**".into(), ".env".into()],
                max_matches: None,
                context_lines: None,
                max_bytes: None,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("sec search")
    else {
        panic!("expected Ok");
    };
    assert!(sec_s.matches.is_empty());
}
