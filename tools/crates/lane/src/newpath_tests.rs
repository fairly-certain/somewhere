use crate::LaneError;
use crate::check::{Need, Refusal};
use crate::lane_tests::{FAMILIES_EMPTY, NewPathFixture};
use crate::map::{MAP_FILE, ORCHESTRATOR};

#[test]
fn new_literal_folder_judged_by_branch_map() {
    let r = NewPathFixture::new();
    let grant = format!("{MAP_FILE} newtop/");
    r.write("newtop/file", "x\n");
    assert!(matches!(
        r.judge("families", "", ""),
        Err(LaneError::NoOwner(_))
    ));

    r.with_map(FAMILIES_EMPTY, "[lanes.families]\npaths = [\"newtop/\"]");
    let res = r.judge("families", "", "").expect("judge");
    assert_eq!(
        res.refused,
        vec![Refusal {
            path: MAP_FILE.into(),
            owner: ORCHESTRATOR.into()
        }]
    );
    assert_eq!(
        res.needs,
        vec![Need {
            path: "newtop/".into(),
            owner: String::new(),
            why: String::new(),
        }]
    );
    assert_eq!(res.branch_owned, vec!["newtop/file"]);

    let res = r.judge("families", "", MAP_FILE).expect("map only");
    assert!(!res.passed());
    assert_eq!(res.needs.len(), 1);

    let res = r.judge("families", "", &grant).expect("granted");
    assert!(res.passed() && !res.logged.is_empty());
    let mut rep_buf = Vec::new();
    res.report(&mut rep_buf);
    let rep = String::from_utf8(rep_buf).expect("utf8");
    assert!(rep.contains(&format!(
        "the primary map gives no owner to newtop/file, so the branch's {MAP_FILE} judges them"
    )));

    r.commit("newtop");
    r.write("newtop/other", "y\n");
    let res = r.judge("families", "", "").expect("later commit");
    assert!(res.passed() && res.branch_owned == vec!["newtop/other"]);
    r.commit("other");

    let rng = format!("{}..HEAD", r.base);
    let res = r.judge("families", &rng, "").expect("range no exc");
    assert!(!res.passed() && res.needs.len() == 1);
    assert!(
        !r.judge("families", &rng, MAP_FILE)
            .expect("range map")
            .passed()
    );
    assert!(
        r.judge("families", &rng, &grant)
            .expect("range grant")
            .passed()
    );

    let c = NewPathFixture::new();
    c.with_map("\"cli/Makefile\",", "\"cli/Makefile\", \"go.work\",");
    c.write("go.work", "go 1.24\n");
    assert!(
        c.judge("checks", "", &format!("{MAP_FILE} go.work"))
            .expect("checks go.work")
            .passed()
    );
}

#[test]
fn branch_map_only_adds_literal_new_paths() {
    let cases = [
        (
            "wildcard",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"*/\"]",
            &["anything/z"][..],
            "\"*/\" has a wildcard",
        ),
        (
            "qmark",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"new?op/\"]",
            &["newtop/z"],
            "has a wildcard",
        ),
        (
            "folded core",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"Core/\"]",
            &["Core/kernel/k.rs"],
            "\"Core/\" folds onto, into or over",
        ),
        (
            "folded inner",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"core/Kernel/\"]",
            &["core/Kernel/wake.rs"],
            "folds onto, into or over",
        ),
        (
            "tracked case",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"DOCS/A.md\"]",
            &["DOCS/A.md"],
            "folds onto, into or over",
        ),
        (
            "other lane",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"core/kernel/k.rs\"]",
            &["core/kernel/k.rs"],
            "folds onto, into or over",
        ),
        (
            "clippy",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\".clippy.toml\"]",
            &[".clippy.toml"],
            "read by clippy",
        ),
        (
            "rustfmt",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"rustfmt.toml\"]",
            &["rustfmt.toml"],
            "read by rustfmt",
        ),
        (
            "toolchain",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"rust-toolchain\"]",
            &["rust-toolchain"],
            "read by rustup",
        ),
        (
            "go.work",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"go.work\"]",
            &["go.work"],
            "read by go",
        ),
        (
            "typos",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"typos.toml\"]",
            &["typos.toml"],
            "read by typos",
        ),
        (
            "root dot",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\".gitattributes\"]",
            &[".gitattributes"],
            "read by git",
        ),
        (
            "nested cargo",
            FAMILIES_EMPTY,
            "[lanes.families]\npaths = [\"newtop/.cargo/\"]",
            &["newtop/.cargo/config.toml"],
            "read by cargo",
        ),
        (
            "removed rule",
            "paths = [\"Cargo.lock\", \"cli/internal/contract/*.gen.go\", \"docs/\"]",
            "paths = [\"Cargo.lock\", \"cli/internal/contract/*.gen.go\"]",
            &["docs/b.md"],
            "the branch removes \"docs/\" (shared)",
        ),
    ];
    for (why, old, new, files, want) in cases {
        let r = NewPathFixture::new();
        r.with_map(old, new);
        for f in files {
            r.write(f, "x\n");
        }
        let mut exc = MAP_FILE.to_owned();
        if let Some(pat) = new.split('"').nth(1)
            && !pat.contains(['*', '?'])
        {
            exc.push(' ');
            exc.push_str(pat);
        }
        let res = r.judge("families", "", &exc).expect("judge");
        assert!(
            !res.passed() && res.map_refused.iter().any(|l| l.contains(want)),
            "{why}: got {:?}, want {want:?}",
            res.map_refused
        );
        r.commit(why);
        r.write("rustfmt.toml", "x\n");
        let later = r.judge("families", "", "").expect("later");
        assert!(
            !later.passed() && !later.map_refused.is_empty(),
            "{why} later"
        );
        let rng = r
            .judge("families", &format!("{}..HEAD", r.base), &exc)
            .expect("range");
        assert!(!rng.passed() && !rng.map_refused.is_empty(), "{why} range");
    }
}
