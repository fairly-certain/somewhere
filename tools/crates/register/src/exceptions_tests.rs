use crate::exceptions::{
    EXCEPTIONS_FILE, Exception, MAX_EXCEPTIONS, VERIFIED, exceptions, parse_exceptions,
    parse_exceptions_with_ceiling,
};
use crate::lint::lint_excepting;
use crate::register_tests::write_file;
use crate::repo_tests::{ENTRY_F6, migrated_repo, want_problem};
use crate::types::{generate, write_indexes};

#[test]
fn epoch_zero_has_no_register_exceptions() {
    let list = exceptions().expect("exceptions");
    assert!(list.is_empty());
    assert_eq!(MAX_EXCEPTIONS, 0);
    let err = parse_exceptions(
        br#"[{"commit":"1111111111111111111111111111111111111111","reason":"test","verified":"index equals generated"}]"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("above the ceiling of 0"), "{err}");
}

#[test]
fn parse_exceptions_refuses_loose_entries() {
    let sha = |i: usize| format!("{:040x}", i + 1);
    let entry = |commit: &str, reason: &str, verified: &str| {
        format!(r#"{{"commit":"{commit}","reason":"{reason}","verified":"{verified}"}}"#)
    };
    let good = entry(&sha(0), "why", VERIFIED);
    let ceiling = 5;
    let six: Vec<String> = (0..=ceiling)
        .map(|i| entry(&sha(i), "why", VERIFIED))
        .collect();
    let cases = [
        (
            "short",
            format!("[{}]", entry(&sha(0)[..9], "why", VERIFIED)),
            "not a full 40-character",
        ),
        (
            "upper",
            format!(
                "[{}]",
                entry(&format!("ABCDEF{}", &sha(0)[6..]), "why", VERIFIED)
            ),
            "not a full 40-character",
        ),
        (
            "no reason",
            format!("[{}]", entry(&sha(0), " ", VERIFIED)),
            "no reason",
        ),
        (
            "other claim",
            format!("[{}]", entry(&sha(0), "why", "looked fine")),
            "the only claim is",
        ),
        ("dup", format!("[{good},{good}]"), "is listed twice"),
        (
            "unknown field",
            format!(
                r#"[{{"commit":"{}","reason":"why","verified":"{VERIFIED}","waive":"content"}}]"#,
                sha(0)
            ),
            "unknown field",
        ),
        (
            "ceiling",
            format!("[{}]", six.join(",")),
            "above the ceiling of 5",
        ),
        (
            "not list",
            format!(r#"{{"commit":"{}"}}"#, sha(0)),
            "invalid type",
        ),
    ];
    for (name, body, want) in cases {
        let err = parse_exceptions_with_ceiling(body.as_bytes(), ceiling)
            .unwrap_err()
            .to_string();
        assert!(err.contains(want), "{name}: got {err:?}, want {want:?}");
    }
    let ok = parse_exceptions_with_ceiling(format!("[{good}]").as_bytes(), ceiling).expect("ok");
    assert_eq!(ok.len(), 1);
}

#[test]
fn listed_commit_is_still_checked_for_content() {
    let (_tmp, _top, root, git) = migrated_repo();
    let listed = |commit: &str| Exception {
        commit: commit.to_owned(),
        reason: "The entry and its index in one commit.".into(),
        verified: VERIFIED.into(),
    };
    write_file(&root.join("findings/F6.md"), ENTRY_F6);
    let idx = generate(&root).expect("gen");
    write_indexes(&root, &idx).expect("write");
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "docs: F6 and its index"]);
    let together = git(&["rev-parse", "HEAD"]);

    let (p, _) = lint_excepting(&root, "main", &[]).expect("lint");
    assert_eq!(p.len(), 1);
    assert!(p[0].contains(&format!("changed by hand in {}", &together[..8])));

    let (p, exc) = lint_excepting(&root, "main", &[listed(&together)]).expect("lint listed");
    assert!(p.is_empty(), "{p:?}");
    assert_eq!(exc.len(), 1);
    assert!(exc[0].contains(&format!("excepted {together}, listed in {EXCEPTIONS_FILE}")));

    let altered = format!(
        "{}{}",
        &together[..39],
        if together.ends_with('0') { "1" } else { "0" }
    );
    let (p, exc) = lint_excepting(&root, "main", &[listed(&altered)]).expect("lint altered");
    want_problem(
        &p,
        &format!("{altered} is not an ancestor of HEAD, so the exception is stale"),
    );
    want_problem(&p, &format!("changed by hand in {}", &together[..8]));
    assert!(exc.is_empty());
}
