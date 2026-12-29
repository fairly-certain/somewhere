use std::fs;
use std::path::Path;

use crate::check::{CheckRequest, LANE_FILE, Refusal, check_repo};
use crate::gomod::go_mod_change;
use crate::grant::{
    Caller, GRANT_LOG, GrantRequest, NEEDS_DIR, NeedList, change_kinds, grant_file, read_grants,
    read_need_list, revoke_grants, write_grant, write_need_list,
};
use crate::lane_tests::{FAMILIES_EMPTY, NewPathFixture, TEST_MAP, fixed_time, git_in, git_repo};
use crate::map::{MAP_FILE, parse};
use crate::newpath::{bad_name, display, fold, quote_ascii};

#[test]
fn fold_joins_case_and_normal_forms() {
    for (a, b) in [
        ("Core", "core"),
        ("CORE/Kernel", "core/kernel"),
        ("Stra\u{00df}e", "stra\u{00df}e"),
        ("e\u{0301}", "\u{00e9}"),
        ("\u{00c9}", "\u{00e9}"),
        ("K", "\u{212a}"),
    ] {
        assert_eq!(fold(a), fold(b), "{a:?} vs {b:?}");
    }
    assert_ne!(fold("core"), fold("cor"));
}

#[test]
fn second_review_holes_are_closed() {
    for path in [
        " families/Cargo.toml",
        "\u{00a0}families/build.rs",
        " ",
        "core/kernel/k.rs ",
        "core/a\tb.rs",
        "core/x\ny.rs",
        "core/a b.rs",
        "core/$(id -u).rs",
        "core/b.rs=nobody",
        "core/-x.rs",
    ] {
        let r = NewPathFixture::new();
        r.write(path, "x\n");
        let res = r.judge("core", "", "").expect("judge");
        assert!(
            !res.passed()
                && res.refused.contains(&Refusal {
                    path: path.into(),
                    owner: String::new()
                }),
            "{path:?}: {:?}",
            res.refused
        );
    }

    let r = NewPathFixture::new();
    r.with_map(FAMILIES_EMPTY, "[lanes.families]\npaths = [\"newtop/\"]");
    let head = git_in(&r.dir, &["rev-parse", "HEAD"]);
    git_in(
        &r.dir,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{head},newtop/sub"),
        ],
    );
    let res = r
        .judge("families", "", &format!("{MAP_FILE} newtop/"))
        .expect("gitlink");
    assert!(
        !res.passed()
            && res
                .map_refused
                .iter()
                .any(|l| l.starts_with("newtop/sub: a gitlink"))
    );

    for name in [
        "core/a\u{202e}b.rs",
        "core/a\u{200b}b.rs",
        "core/\u{feff}a.rs",
        "core/a\u{2066}b.rs",
        "core/a\u{e000}b.rs",
        "core/a\u{0378}b.rs",
        "core/a\u{00a0}b.rs",
    ] {
        assert!(!bad_name(name).is_empty(), "{name:?} should be refused");
    }
    for name in [
        "core/\u{ff43}ore.rs",
        "core/c\u{0301}ore.rs",
        "docs/caf\u{00e9}.md",
    ] {
        assert!(bad_name(name).is_empty(), "{name:?} should be allowed");
    }
    assert_eq!(display("core/a\u{202e}b.rs"), "\"core/a\\u202eb.rs\"");
    assert_eq!(display("core/plain.rs"), "core/plain.rs");
}

#[test]
fn grant_seat_revoke_and_corruption_checks() {
    let (_tmp, dir) = git_repo(&["core/kernel/k.rs"]);
    git_in(&dir, &["branch", "lane/families/k"]);
    git_in(&dir, &["checkout", "-q", "lane/families/k"]);
    fs::write(dir.join("core/kernel/k.rs"), "changed\n").expect("write");
    git_in(&dir, &["commit", "-q", "-am", "k"]);
    git_in(&dir, &["checkout", "-q", "main"]);
    let head = git_in(&dir, &["rev-parse", "lane/families/k"]);
    let base = git_in(&dir, &["rev-parse", "main"]);
    let blob = git_in(&dir, &["rev-parse", "lane/families/k:core/kernel/k.rs"]);
    let req = GrantRequest {
        dir: dir.clone(),
        caller: Caller {
            cwd: dir.to_string_lossy().into_owned(),
            env_lane: String::new(),
            terminal: false,
            parent: "test".into(),
        },
        branch: "lane/families/k".into(),
        owner: String::new(),
        paths: vec!["core/kernel/k.rs".into()],
        refusal: String::new(),
        head: head.clone(),
        now: fixed_time(),
    };
    let (g, file) = write_grant(&req, None).expect("write_grant");
    assert_eq!(g.head, head);
    assert_eq!(g.base, base);
    assert_eq!(
        g.entries.get("core/kernel/k.rs").map(String::as_str),
        Some(format!("100644 {blob}").as_str())
    );
    assert!(file.ends_with(Path::new("somewhere").join(GRANT_LOG)));

    let wt_tmp = tempfile::tempdir().expect("wt temp");
    let wt = wt_tmp.path().join("wt");
    git_in(
        &dir,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "lane/core/w",
            &wt.to_string_lossy(),
        ],
    );
    let mut bad = req.clone();
    bad.caller.env_lane = "core".into();
    assert!(write_grant(&bad, None).is_err());
    let mut bad = req.clone();
    bad.branch = "main".into();
    assert!(write_grant(&bad, None).is_err());
    let mut bad = req.clone();
    bad.paths = vec!["*/".into()];
    assert!(write_grant(&bad, None).is_err());
    let mut bad = req.clone();
    bad.caller.cwd = wt.to_string_lossy().into_owned();
    assert!(write_grant(&bad, None).is_err());
    let mut bad = req.clone();
    bad.dir = wt.clone();
    assert!(write_grant(&bad, None).is_err());

    revoke_grants(&req).expect("revoke");
    assert!(
        read_grants(&file, "lane/families/k")
            .expect("read")
            .is_empty()
    );

    let mut data = fs::read(&file).expect("read");
    data.extend_from_slice(br#"{"kind":"revoke","branch":"lane/fam"#);
    fs::write(&file, &data).expect("corrupt");
    let err = write_grant(&req, None).unwrap_err().to_string();
    assert!(err.contains("is not a whole record"), "got {err}");
}

#[test]
fn parallel_grants_write_whole_lines() {
    let (_tmp, dir) = git_repo(&["core/kernel/k.rs"]);
    git_in(&dir, &["branch", "lane/families/k"]);
    let errs: Vec<Option<String>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..40)
            .map(|i| {
                let d = dir.clone();
                s.spawn(move || {
                    let req = GrantRequest {
                        dir: d.clone(),
                        caller: Caller {
                            cwd: d.to_string_lossy().into_owned(),
                            ..Default::default()
                        },
                        branch: "lane/families/k".into(),
                        owner: String::new(),
                        paths: vec![format!("core/p{i}.rs")],
                        refusal: String::new(),
                        head: "lane/families/k".into(),
                        now: fixed_time(),
                    };
                    write_grant(&req, None).err().map(|e| e.to_string())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect()
    });
    if let Some(e) = errs.into_iter().flatten().next() {
        panic!("parallel grant failed: {e}");
    }
    let got = read_grants(&grant_file(&dir.join(".git")), "lane/families/k").expect("read");
    assert_eq!(got.len(), 40);
}

#[test]
fn branch_name_is_lane_and_merge_refused() {
    let m = parse(TEST_MAP.as_bytes()).expect("map");
    let (_tmp, dir) = git_repo(&["core/kernel/k.rs", "cli/mk/x.mk"]);
    git_in(&dir, &["checkout", "-q", "-b", "lane/interfaces/x"]);
    let file = dir.join(".git").join(LANE_FILE);
    fs::write(dir.join("core/kernel/k.rs"), "v1\n").expect("write");
    git_in(&dir, &["add", "-A"]);

    for content in ["", "orchestrator\n", "core\n"] {
        fs::write(&file, content).expect("lane file");
        let r = check_repo(&CheckRequest {
            dir: dir.clone(),
            env_lane: String::new(),
            exception: String::new(),
            range: String::new(),
            lane: String::new(),
            map: m.clone(),
            now: fixed_time(),
        })
        .expect("check");
        assert_eq!(r.lane, "interfaces");
        assert!(!r.passed());
    }
    let head = git_in(&dir, &["rev-parse", "HEAD"]);
    fs::write(dir.join(".git").join("MERGE_HEAD"), format!("{head}\n")).expect("merge head");
    let r = check_repo(&CheckRequest {
        dir,
        env_lane: String::new(),
        exception: String::new(),
        range: String::new(),
        lane: String::new(),
        map: m,
        now: fixed_time(),
    })
    .expect("merge check");
    assert!(
        !r.passed()
            && r.map_refused
                .iter()
                .any(|l| l.starts_with("a merge commit"))
    );
}

#[test]
fn shared_gomod_changes_only_free_requirements() {
    let base = "module m\n\ngo 1.26.6\n\ntoolchain go1.26.11\n\nrequire (\n\tgolang.org/x/text v0.40.0\n\tgithub.com/spf13/cobra v1.8.0\n)\n";
    let cases = [
        (base.replace("v1.8.0", "v1.9.0"), ""),
        (
            base.replace("v0.40.0", "v0.41.0"),
            "require of golang.org/x/text",
        ),
        (
            format!("{base}require golang.org/x/sys v0.1.0\n"),
            "require of golang.org/x/sys",
        ),
        (format!("{base}require golang.org/x/mod v0.1.0\n"), ""),
        (base.replace("module m", "module m // a comment"), ""),
        (
            format!("{base}replace golang.org/x/text => github.com/example/text v0.40.0\n"),
            "replace",
        ),
        (base.replace("go1.26.11", "go1.27.0"), "toolchain"),
        (base.replace("go 1.26.6", "go 1.27"), "go"),
        (format!("{base}godebug default=go1.20\n"), "godebug"),
        (
            format!("{base}exclude golang.org/x/text v0.39.0\n"),
            "exclude",
        ),
        (format!("{base}retract v0.1.0\n"), "retract"),
        (
            format!("{base}tool golang.org/x/tools/cmd/stringer\n"),
            "tool",
        ),
    ];
    for (after, want) in cases {
        let got = go_mod_change(base, &after);
        if want.is_empty() {
            assert!(got.is_empty(), "{after}: {got}");
        } else {
            assert!(got.contains(want), "{after}: {got:?}, want {want:?}");
        }
    }
}

#[test]
fn refusal_list_digest_and_exact_verification() {
    let (_tmp, dir) = git_repo(&["core/kernel/k.rs"]);
    git_in(&dir, &["checkout", "-q", "-b", "lane/families/k"]);
    fs::write(dir.join("core/kernel/k.rs"), "changed\n").expect("write");
    git_in(&dir, &["commit", "-q", "-am", "k"]);
    let tip = git_in(&dir, &["rev-parse", "HEAD"]);
    let base = git_in(&dir, &["rev-parse", "main"]);
    git_in(&dir, &["checkout", "-q", "main"]);
    let common = dir.join(".git");
    let id = write_need_list(
        &common,
        &NeedList {
            branch: "lane/families/k".into(),
            lane: "families".into(),
            time: fixed_time(),
            tip: tip.clone(),
            base: base.clone(),
            paths: vec!["core/kernel/k.rs".into()],
            needs: Vec::new(),
            entries: Default::default(),
            kinds: Default::default(),
        },
    )
    .expect("write need list");
    let req = GrantRequest {
        dir: dir.clone(),
        caller: Caller {
            cwd: dir.to_string_lossy().into_owned(),
            ..Default::default()
        },
        branch: String::new(),
        owner: String::new(),
        paths: Vec::new(),
        refusal: id.clone(),
        head: String::new(),
        now: fixed_time(),
    };
    assert!(write_grant(&req, None).is_ok());

    let list_path = common
        .join("somewhere")
        .join(NEEDS_DIR)
        .join(format!("{id}.json"));
    let tampered = fs::read_to_string(&list_path)
        .expect("read")
        .replace("\"families\"", "\"core\"");
    fs::write(&list_path, tampered).expect("tamper");
    assert!(read_need_list(&common, &id).is_err());
}

#[test]
fn rename_kind_contains_escaped_unicode_when_quoted() {
    let (_tmp, dir) = git_repo(&["core/kernel/k.rs"]);
    git_in(
        &dir,
        &["mv", "core/kernel/k.rs", "core/kernel/k\u{202e}sr.txt"],
    );
    git_in(&dir, &["commit", "-q", "-m", "rename"]);
    let kinds = change_kinds(&dir, "HEAD~1", "HEAD").expect("kinds");
    let kind = kinds.get("core/kernel/k.rs").expect("kind");
    assert!(kind.contains("renamed to core/kernel/k\u{202e}sr.txt"));
    assert!(quote_ascii(kind).contains("\\u202e"));
}
