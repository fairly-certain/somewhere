use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compute::workspace_fs::{
    EditOp, ExecStep, ListRequest, PatchEdit, PatchRequest, ReadItem, ReadRequest, SearchRequest,
    StatRequest, WarmExecRequest, WorkspaceFsReply,
};
use sw_compute::{
    Allocation, Clock, Deps, GuestPath, InstanceConfig, InstanceId, InventoryQuery, Isolation,
    MachineState, ManualClock, OperationContext, Persistence, ProviderError, ProviderKind, RunDir,
    RunReply, RunRequest, Verb, reason,
};
use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId};

use crate::{HostdirRegistry, KIND, VERBS, constraints, factory, factory_with_registry};

fn test_clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::new(Timestamp::UNIX_EPOCH))
}

pub(super) fn test_op() -> OperationContext {
    OperationContext::unleased(
        OperationId::from_parts(Timestamp::UNIX_EPOCH, 1),
        DaemonIdentity::alone(DaemonId::from_parts(Timestamp::UNIX_EPOCH, 1)),
        CapabilityName::new("machine.exec.v1").expect("cap"),
        None,
    )
}

fn build_instance(registry: HostdirRegistry, config: serde_json::Value) -> sw_compute::Instance {
    let fac = factory_with_registry(registry).expect("factory");
    let cfg = InstanceConfig {
        id: InstanceId::new("local-dirs").expect("id"),
        kind: ProviderKind::new(KIND).expect("kind"),
        configuration: config,
    };
    (fac.build)(&fac, &cfg, &Deps::clock(test_clock())).expect("instance")
}

#[test]
fn constraints_and_verbs_are_enroll_only_process_isolation() {
    let c = constraints();
    assert_eq!(c.isolation, Isolation::Process);
    assert_eq!(c.persistence, Persistence::Persistent);
    assert_eq!(c.allocation, Allocation::Enroll);
    assert!(!c.channel);
    assert_eq!(VERBS, &[Verb::Inventory, Verb::Run]);

    let fac = factory().expect("factory");
    assert_eq!(fac.kind.as_str(), KIND);
    let inst = build_instance(HostdirRegistry::in_memory(), json!({}));
    assert!(inst.inventory.is_some());
    assert!(inst.executor.is_some());
    assert!(inst.workspace_fs.is_some());
    assert!(inst.allocator.is_none());
    assert!(inst.lifecycle.is_none());
}

#[test]
fn enroll_validates_name_and_refuses_sensitive_roots() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    let reg = HostdirRegistry::open(state).expect("registry");

    for bad in [
        "",
        "Upper",
        "-lead",
        "has_underscore",
        "a.b",
        &"a".repeat(64),
    ] {
        assert!(
            reg.enroll(bad, &repo, None, &[]).is_err(),
            "expected invalid name refusal for {bad:?}"
        );
    }
    assert!(reg.enroll("root", Path::new("/"), None, &[]).is_err());
    if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
        assert!(reg.enroll("home", &home, None, &[]).is_err());
        let ssh = home.join(".ssh");
        if ssh.is_dir() {
            assert!(reg.enroll("ssh-dir", &ssh, None, &[]).is_err());
        }
    }
    let file = tmp.path().join("not-a-dir.txt");
    std::fs::write(&file, b"hi").expect("file");
    assert!(reg.enroll("plain-file", &file, None, &[]).is_err());
}

#[tokio::test(start_paused = true)]
async fn enroll_single_and_multi_repo_inventory_and_persistence() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    std::fs::create_dir_all(repo_a.join(".somewhere")).expect("repo-a");
    std::fs::create_dir_all(&repo_b).expect("repo-b");
    std::fs::write(repo_a.join(".somewhere/routes"), b"GET /health\n").expect("routes");

    let reg = HostdirRegistry::open(state.clone()).expect("registry");
    let a = reg
        .enroll("app-a", &repo_a, Some("work".into()), &[])
        .expect("enroll a");
    let b = reg
        .enroll("app-b", &repo_b, None, &["api 3000".into()])
        .expect("enroll b");
    assert_eq!(a.generation, 1);
    assert_eq!(b.generation, 2);

    let b_routes = reg.routes_file("app-b").expect("routes file");
    let mode = std::fs::metadata(&b_routes)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(
        reg.routes_file("app-a").expect("fallback routes"),
        std::fs::canonicalize(repo_a.join(".somewhere/routes")).expect("canon")
    );

    let inst = build_instance(reg.clone(), json!({}));
    let inv = inst.inventory.as_ref().expect("inventory");
    let page = inv
        .observe(InventoryQuery::default())
        .await
        .expect("observe");
    assert!(page.complete());
    assert_eq!(page.resources.len(), 2);

    let ra = page.find("app-a").expect("app-a");
    assert_eq!(ra.state, MachineState::Running);
    assert_eq!(ra.address.as_deref(), Some("127.0.0.1"));
    assert_eq!(
        ra.metadata.get("isolation").map(String::as_str),
        Some("network_only")
    );
    assert_eq!(
        ra.metadata.get("mode").map(String::as_str),
        Some("enrolled")
    );
    assert_eq!(ra.metadata.get("realm").map(String::as_str), Some("work"));
    assert!(ra.metadata.contains_key("routes_file"));

    // Filtered query works.
    let single = inv
        .observe(InventoryQuery {
            names: vec!["app-b".into()],
            if_none_match: None,
        })
        .await
        .expect("single");
    assert_eq!(single.resources.len(), 1);
    assert_eq!(single.resources[0].name, "app-b");

    // Re-enroll bumps generation and survives reload.
    let a2 = reg
        .enroll("app-a", &repo_a, Some("personal".into()), &[])
        .expect("re-enroll");
    assert!(a2.generation > b.generation);
    drop(reg);
    let reloaded = HostdirRegistry::open(state).expect("reload");
    assert_eq!(reloaded.list().len(), 2);
    assert_eq!(reloaded.get("app-a").expect("a").generation, a2.generation);
    assert_eq!(
        reloaded.get("app-a").expect("a").realm.as_deref(),
        Some("personal")
    );
}

#[tokio::test(start_paused = true)]
async fn fs_read_patch_stat_list_search_and_stale_digest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join("src")).expect("src");
    std::fs::write(
        repo.join("src/main.rs"),
        b"fn main() {\n    println!(\"hi\");\n}\n",
    )
    .expect("main");

    let reg = HostdirRegistry::open(state).expect("reg");
    reg.enroll("demo", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg, json!({}));
    let fs = inst.workspace_fs.as_ref().expect("workspace_fs");
    let op = test_op();

    let WorkspaceFsReply::Ok(read) = fs
        .read(
            &op,
            ReadRequest {
                machine: "demo".into(),
                root: RunDir::Home,
                items: vec![ReadItem {
                    path: "src/main.rs".into(),
                    ..ReadItem::default()
                }],
                max_total_bytes: None,
                include_line_numbers: true,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("read")
    else {
        panic!("expected Ok");
    };
    let digest = read.items[0].sha256.clone().expect("sha256");
    assert!(read.items[0].content.contains("     1\tfn main()"));

    // Stale digest refuses the whole batch without writing.
    let WorkspaceFsReply::Ok(stale) = fs
        .patch(
            &op,
            PatchRequest {
                machine: "demo".into(),
                root: RunDir::Home,
                edits: vec![
                    PatchEdit {
                        path: "new.txt".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"should not exist".to_vec(),
                            create_parents: false,
                            overwrite: false,
                        },
                    },
                    PatchEdit {
                        path: "src/main.rs".into(),
                        expected_sha256: Some("sha256:deadbeef".into()),
                        op: EditOp::ReplaceExact {
                            target: "hi".into(),
                            replacement: "bye".into(),
                            expected_matches: Some(1),
                            replace_all: false,
                        },
                    },
                ],
                return_before_bytes_limit: None,
                fsync: true,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("stale patch")
    else {
        panic!("expected Ok");
    };
    assert!(!stale.applied);
    assert_eq!(stale.error.expect("err").code, "stale_digest");
    assert!(!repo.join("new.txt").exists());

    // Valid batch applies ReplaceExact + WriteFile + ReplaceRange.
    let WorkspaceFsReply::Ok(applied) = fs
        .patch(
            &op,
            PatchRequest {
                machine: "demo".into(),
                root: RunDir::Home,
                edits: vec![
                    PatchEdit {
                        path: "src/main.rs".into(),
                        expected_sha256: Some(digest),
                        op: EditOp::ReplaceExact {
                            target: "hi".into(),
                            replacement: "hello".into(),
                            expected_matches: Some(1),
                            replace_all: false,
                        },
                    },
                    PatchEdit {
                        path: "notes/todo.txt".into(),
                        expected_sha256: None,
                        op: EditOp::WriteFile {
                            content: b"one\ntwo\n".to_vec(),
                            create_parents: true,
                            overwrite: false,
                        },
                    },
                ],
                return_before_bytes_limit: None,
                fsync: true,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("patch")
    else {
        panic!("expected Ok");
    };
    assert!(applied.applied);
    assert_eq!(applied.touched.len(), 2);
    assert_eq!(applied.before_snapshots.len(), 2);
    assert!(
        std::fs::read_to_string(repo.join("src/main.rs"))
            .unwrap()
            .contains("hello")
    );

    // Stat & list & search.
    let WorkspaceFsReply::Ok(st) = fs
        .stat(
            &op,
            StatRequest {
                machine: "demo".into(),
                root: RunDir::Home,
                paths: vec!["src/main.rs".into(), "missing.rs".into()],
                include_sha256: true,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("stat")
    else {
        panic!("expected Ok");
    };
    assert!(st.items[0].exists);
    assert_eq!(st.items[0].kind.as_deref(), Some("file"));
    assert!(st.items[0].sha256.is_some());
    assert!(!st.items[1].exists);

    let WorkspaceFsReply::Ok(listed) = fs
        .list(
            &op,
            ListRequest {
                machine: "demo".into(),
                root: RunDir::Home,
                path: String::new(),
                depth: Some(2),
                max_entries: None,
                include_hidden: Some(false),
                skip: None,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("list")
    else {
        panic!("expected Ok");
    };
    assert!(listed.entries.iter().any(|e| e.path == "src/main.rs"));

    let WorkspaceFsReply::Ok(found) = fs
        .search(
            &op,
            SearchRequest {
                machine: "demo".into(),
                root: RunDir::Home,
                pattern: "println!.*hello".into(),
                literal: false,
                case_sensitive: Some(true),
                globs: vec!["*.rs".into()],
                max_matches: None,
                context_lines: Some(1),
                max_bytes: None,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("search")
    else {
        panic!("expected Ok");
    };
    assert_eq!(found.matches.len(), 1);
    assert_eq!(found.matches[0].line, 2);
}

#[tokio::test(start_paused = true)]
async fn fs_refuses_traversal_symlink_escape_forbidden_subpaths_and_special_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("secret.txt");
    std::fs::create_dir_all(repo.join(".ssh")).expect("ssh");
    std::fs::create_dir_all(repo.join(".config/somewhere")).expect("cfg");
    std::fs::create_dir_all(repo.join(".local/state/somewhere")).expect("lst");
    std::fs::write(&outside, b"top-secret").expect("outside");
    std::fs::write(repo.join(".ssh/id_ed25519"), b"key").expect("key");
    std::fs::write(repo.join(".config/somewhere/config.toml"), b"cfg").expect("cfg");
    std::fs::write(repo.join(".local/state/somewhere/swd.db"), b"db").expect("db");
    symlink(&outside, repo.join("escape-link")).expect("symlink");

    let fifo = repo.join("named.pipe");
    let mkfifo_ok = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .is_ok_and(|s| s.success());

    let reg = HostdirRegistry::open(state).expect("reg");
    reg.enroll("sec", &repo, None, &[]).expect("enroll");
    let inst = build_instance(reg, json!({}));
    let fs = inst.workspace_fs.as_ref().expect("fs");
    let op = test_op();

    let mut paths = vec![
        "../secret.txt",
        outside.to_str().expect("utf8"),
        "escape-link",
        ".ssh/id_ed25519",
        ".config/somewhere/config.toml",
        ".local/state/somewhere/swd.db",
    ];
    if mkfifo_ok {
        paths.push("named.pipe");
    }
    let WorkspaceFsReply::Ok(read) = fs
        .read(
            &op,
            ReadRequest {
                machine: "sec".into(),
                root: RunDir::Home,
                items: paths
                    .iter()
                    .map(|p| ReadItem {
                        path: (*p).to_owned(),
                        ..ReadItem::default()
                    })
                    .collect(),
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
    for (path, item) in paths.iter().zip(read.items.iter()) {
        let err = item
            .error
            .as_ref()
            .unwrap_or_else(|| panic!("expected refusal for {path}"));
        if *path == "named.pipe" {
            assert_eq!(err.code, "not_regular", "{path}: {err:?}");
        } else {
            assert_eq!(err.code, "escape_refused", "{path}: {err:?}");
        }
    }
}

#[tokio::test]
async fn exec_absent_stopped_warm_exec_and_detach_preserves_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join("sub")).expect("sub");
    std::fs::write(repo.join("keep.txt"), b"precious").expect("keep");

    let reg = HostdirRegistry::open(state.clone()).expect("reg");
    let work = reg
        .enroll("work", &repo, None, &["web 8080".into()])
        .expect("enroll");
    let work_routes = work.routes_file.clone().expect("routes file");
    let inst = build_instance(reg.clone(), json!({}));
    let exec = inst.executor.as_ref().expect("exec");
    let fs = inst.workspace_fs.as_ref().expect("fs");
    let op = test_op();

    // Absent machine -> SW_PROVIDER_TARGET_ABSENT.
    let err = exec
        .run(
            &op,
            RunRequest::home("nope", ["true"], SignedDuration::from_secs(5)),
        )
        .await
        .expect_err("absent");
    assert!(matches!(
        err,
        ProviderError::Refused(ref r) if r.reason == reason::SW_PROVIDER_TARGET_ABSENT
    ));

    // Runs inside confined relative subdir.
    let req = RunRequest::home("work", ["pwd"], SignedDuration::from_secs(5))
        .under_home(GuestPath::new("sub").expect("sub"))
        .with_env(BTreeMap::from([("SW_TEST".into(), "1".into())]));
    let RunReply::Ran(session) = exec.run(&op, req).await.expect("run") else {
        panic!("expected Ran");
    };
    let out = session.output().await.expect("output");
    assert_eq!(out.status, 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        std::fs::canonicalize(repo.join("sub"))
            .expect("canon")
            .to_string_lossy()
    );

    // Warm exec stops on error.
    let WorkspaceFsReply::Ok(warm) = fs
        .warm_exec(
            &op,
            WarmExecRequest {
                machine: "work".into(),
                root: RunDir::Home,
                steps: vec![
                    ExecStep {
                        argv: vec!["sh".into(), "-c".into(), "exit 7".into()],
                        env: BTreeMap::new(),
                        timeout: None,
                        directory: None,
                    },
                    ExecStep {
                        argv: vec!["echo".into(), "skipped".into()],
                        env: BTreeMap::new(),
                        timeout: None,
                        directory: None,
                    },
                ],
                stop_on_error: Some(true),
                env: BTreeMap::new(),
                step_timeout: None,
                max_output_bytes: None,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("warm_exec")
    else {
        panic!("expected Ok");
    };
    assert!(!warm.ok);
    assert_eq!(warm.steps.len(), 1);
    assert_eq!(warm.steps[0].exit_code, 7);

    // Tracked background process group is killed on detach while enrolled files stay intact.
    let mut sleeper = std::process::Command::new("sh")
        .args(["-c", "sleep 60"])
        .process_group_zero()
        .spawn()
        .expect("spawn sleeper");
    let pid = sleeper.id();
    assert!(reg.register_pgid("work", work.generation, pid));
    assert_eq!(reg.active_pgid_count("work"), 1);

    let detached = reg.detach("work").expect("detach");
    assert_eq!(detached.name, "work");
    assert_eq!(reg.active_pgid_count("work"), 0);
    let status = sleeper.wait().expect("wait killed");
    assert!(!status.success());
    assert!(repo.join("keep.txt").is_file());
    assert_eq!(
        std::fs::read_to_string(repo.join("keep.txt")).unwrap(),
        "precious"
    );
    assert!(reg.routes_file("work").is_none());
    assert!(!work_routes.exists());
}

#[tokio::test(start_paused = true)]
async fn removed_directory_reports_stopped_and_not_running() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state = tmp.path().join("state");
    let repo = tmp.path().join("ephemeral");
    std::fs::create_dir_all(&repo).expect("repo");

    let reg = HostdirRegistry::open(state).expect("reg");
    reg.enroll("gone", &repo, None, &[]).expect("enroll");
    std::fs::remove_dir_all(&repo).expect("remove repo");

    let inst = build_instance(reg, json!({}));
    let inv = inst.inventory.as_ref().expect("inventory");
    let page = inv
        .observe(InventoryQuery::default())
        .await
        .expect("observe");
    assert!(page.complete());
    assert_eq!(
        page.find("gone").expect("gone").state,
        MachineState::Stopped
    );

    let op = test_op();
    let exec = inst.executor.as_ref().expect("exec");
    let reply = exec
        .run(
            &op,
            RunRequest::home("gone", ["true"], SignedDuration::from_secs(5)),
        )
        .await
        .expect("run");
    assert!(matches!(
        reply,
        RunReply::NotRunning {
            state: MachineState::Stopped
        }
    ));

    let fs = inst.workspace_fs.as_ref().expect("fs");
    let fs_reply = fs
        .stat(
            &op,
            StatRequest {
                machine: "gone".into(),
                root: RunDir::Home,
                paths: vec!["a.txt".into()],
                include_sha256: false,
                timeout: SignedDuration::from_secs(5),
            },
        )
        .await
        .expect("stat");
    assert!(matches!(
        fs_reply,
        WorkspaceFsReply::NotRunning(MachineState::Stopped)
    ));
}

trait TestProcessGroup {
    fn process_group_zero(&mut self) -> &mut Self;
}

impl TestProcessGroup for std::process::Command {
    fn process_group_zero(&mut self) -> &mut Self {
        use std::os::unix::process::CommandExt as _;
        self.process_group(0)
    }
}
