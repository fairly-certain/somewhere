use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;

use crate::RegisterError;
use crate::allocate::new_log;
use crate::lint::lint;
use crate::markdown::MAX_SLUG;
use crate::migrate::{migrate, prepare};
use crate::types::{
    Entry, FINDINGS, KINDS, LOG, TEMPLATE, generate, markers, stale, write_indexes,
};

pub(crate) const SMALL_FINDINGS: &str = "# Findings

See the [plan](plan.md#states).

## Isolation

| ID | Finding | Source | Affects | State |
| --- | --- | --- | --- | --- |
| F1 | One | [a](evidence/a.md#x) | S8 | open |
| F2 | Two `a\\|b` | b | c | verify |

## Diagnosis

| ID | Finding | Source | Affects | State |
| --- | --- | --- | --- | --- |
| F5 | Five | c | d | owner |
";

pub(crate) const SMALL_LOG: &str = "# Log

One line per task.

| Date | Slice | Host | Brief | Outcome | Commit | Not verified |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-11-16 | K4 | Linux | Brief | Done ([e](evidence/e.md)) | abc | none |
| 2026-11-16 | K4 | Linux | Again | Done | def | none |
| 2026-11-17 | The kill gate's run | Mac | Brief | Done | 123 | none |
";

pub(crate) fn fixed_now() -> Timestamp {
    "2026-11-17T14:32:05Z".parse().expect("timestamp")
}

pub(crate) fn write_file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, text).expect("write");
}

pub(crate) fn read_file(path: &Path) -> String {
    fs::read_to_string(path).expect("read")
}

pub(crate) fn small_registers() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().to_path_buf();
    write_file(&root.join("findings.md"), SMALL_FINDINGS);
    write_file(&root.join("implementation-log.md"), SMALL_LOG);
    (tmp, root)
}

fn table_rows(text: &str) -> usize {
    let mut rows: isize = 0;
    for line in text.split('\n') {
        if line.starts_with("| --- |") {
            rows -= 2;
        } else if !line.starts_with('|') {
            continue;
        }
        rows += 1;
    }
    rows.max(0) as usize
}

#[test]
fn migration_fixtures_round_trip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
    for &kind in KINDS {
        let src = testdata.join(format!("{}.in", kind.index));
        let data = fs::read_to_string(&src).expect("read fixture");
        write_file(&root.join(kind.index), &data);
    }

    let err = migrate(root).unwrap_err().to_string();
    for want in [
        "line 110 (F35): out of numeric order",
        "line 122 (2026-11-05, 9): 5 cells",
        "line 270 (2026-11-08, R2): 4 cells",
        "line 271 (2026-11-08, Q6): 4 cells",
        "line 273 (2026-11-08, R3): 4 cells",
        "line 282 (2026-11-09, M6 O5 install): 5 cells",
        "line 347 (2026-11-13, K1 pushed, and CI on the push): 8 cells",
        "migrate --prepare",
    ] {
        assert!(err.contains(want), "missing {want:?} in:\n{err}");
    }
    for &kind in KINDS {
        assert!(!root.join(kind.folder).exists());
    }

    let changes = prepare(root).expect("prepare");
    assert_eq!(changes.len(), 7, "changes={changes:?}");
    let mut prepared = BTreeMap::new();
    for &kind in KINDS {
        prepared.insert(kind.index, read_file(&root.join(kind.index)));
    }
    assert!(prepared[LOG.index].contains("(F176). Attempt 2 of run `12345678901`"));
    assert!(prepare(root).expect("second prepare").is_empty());

    let done = migrate(root).expect("migrate");
    assert_eq!(done.len(), 2);
    for m in done {
        let want = table_rows(&prepared[m.kind.index]);
        let count = fs::read_dir(root.join(m.kind.folder)).expect("dir").count();
        assert_eq!(m.rows, want);
        assert_eq!(m.entries, want);
        assert_eq!(count, want + 1);
        let got = read_file(&root.join(m.kind.index));
        let mut parts = got.splitn(3, '\n');
        let first = parts.next().expect("l1");
        let second = parts.next().expect("l2");
        let rest = parts.next().expect("rest");
        assert_eq!(second, m.kind.generated_line());
        assert_eq!(format!("{first}\n{rest}"), prepared[m.kind.index]);
    }
    assert!(stale(root).expect("stale").is_empty());
    assert!(
        migrate(root)
            .unwrap_err()
            .to_string()
            .contains("already exists")
    );

    let f35 = read_file(&root.join("findings/F35.md"));
    assert!(f35.contains("# F35\n\n## Section\n\nopen-items-from-cut-and-partly-cut-slices\n"));
    assert!(f35.contains("[requests to the runtime's owner](../durability/runtime-requests.md)"));

    let tmpl = read_file(&root.join("findings").join(TEMPLATE));
    assert!(tmpl.contains("[`docs/reviews/forge-core`](../../../../reviews/forge-core/README.md)"));

    for &kind in KINDS {
        let (tbytes, files) = kind.read_folder(root).expect("read folder");
        let tstr = std::str::from_utf8(&tbytes).expect("utf8");
        let secs = markers(tstr);
        for (name, data) in files {
            let (_, probs) = kind.entry_problems(&name, &data, &secs);
            assert!(probs.is_empty(), "{name}: {probs:?}");
        }
    }
}

#[test]
fn link_rule_cannot_move_is_refused() {
    for link in ["[a](<b c.md>)", "[a](#isolation)", "<a href=\"b.md\">a</a>"] {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_file(
            &tmp.path().join("findings.md"),
            &SMALL_FINDINGS.replace("| F5 | Five |", &format!("| F5 | Five {link} |")),
        );
        write_file(&tmp.path().join("implementation-log.md"), SMALL_LOG);
        let err = migrate(tmp.path()).unwrap_err().to_string();
        assert!(
            err.contains("line 16 (F5): the Finding cell holds"),
            "{link}: {err}"
        );

        let mut text = BTreeMap::new();
        text.insert("Section".into(), "isolation".into());
        text.insert("Finding".into(), format!("Five {link}"));
        text.insert("State".into(), "open".into());
        let data = FINDINGS.format_entry(&Entry {
            id: "F5".into(),
            text,
        });
        let (_, probs) = FINDINGS.entry_problems("F5.md", &data, &["isolation".into()]);
        assert_eq!(probs.len(), 1);
        assert!(probs[0].contains("a link the entry and the index cannot both resolve"));
    }
    assert!(crate::markdown::unsafe_link("`[a](#b)` and `<a href=x>`").is_none());
}

#[test]
fn stray_file_in_folder_is_an_error() {
    for stray in ["F904.MD", "F904.txt", "notes"] {
        let (_tmp, root) = small_registers();
        migrate(&root).expect("migrate");
        write_file(&root.join("findings").join(stray), "# F904\n");
        let err = generate(&root).unwrap_err().to_string();
        assert!(err.contains("neither an entry nor index.tmpl.md") && err.contains(stray));
        assert!(stale(&root).is_err());
    }
}

#[test]
fn stale_index_fails_check() {
    let (_tmp, root) = small_registers();
    migrate(&root).expect("migrate");
    write_file(
        &root.join("findings/F9.md"),
        "# F9\n\n## Section\n\ndiagnosis\n\n## Finding\n\nNew\n\n## Source\n\nx\n\n## Affects\n\ny\n\n## State\n\nopen\n",
    );
    fs::remove_file(root.join("findings/F2.md")).expect("rm");
    let st = stale(&root).expect("stale");
    assert_eq!(st.len(), 1);
    assert!(
        st[0].starts_with(
            "findings.md is stale: 1 lines only in the file, 1 only in the generation"
        )
    );
    let indexes = generate(&root).expect("gen");
    write_indexes(&root, &indexes).expect("write");
    assert!(stale(&root).expect("stale after").is_empty());
}

#[test]
fn before_migration_is_not_migrated() {
    let (_tmp, root) = small_registers();
    let before = read_file(&root.join("findings.md"));
    assert!(matches!(generate(&root), Err(RegisterError::NotMigrated)));
    assert!(matches!(stale(&root), Err(RegisterError::NotMigrated)));
    assert!(matches!(lint(&root, ""), Err(RegisterError::NotMigrated)));
    assert!(matches!(
        new_log(&root, "K5", fixed_now()),
        Err(RegisterError::NotMigrated)
    ));
    assert_eq!(read_file(&root.join("findings.md")), before);
}

#[test]
fn entry_is_read_strictly() {
    let mut text = BTreeMap::new();
    text.insert("Section".into(), "s".into());
    text.insert("Finding".into(), "f".into());
    text.insert("State".into(), "open".into());
    let good = FINDINGS.format_entry(&Entry {
        id: "F3".into(),
        text,
    });
    let good_s = String::from_utf8(good.clone()).expect("utf8");
    assert!(FINDINGS.parse_entry("F3.md", &good).is_ok());
    let cases = [
        (
            "F4.md",
            good_s.clone(),
            "the first line must be the heading",
        ),
        (
            "G3.md",
            good_s.replace("# F3", "# G3"),
            "not a name of the findings",
        ),
        (
            "F3.md",
            format!("{good_s}\n## Owner\n\nme\n"),
            "unknown section \"Owner\"",
        ),
        (
            "F3.md",
            good_s.replace("## Affects\n", ""),
            "section \"Affects\" is missing",
        ),
        (
            "F3.md",
            format!("{good_s}\n## State\n\nopen\n"),
            "section \"State\" appears twice",
        ),
        (
            "F3.md",
            good_s.replace("\nf\n", "\nf\n\nmore\n"),
            "section \"Finding\" holds 3 lines",
        ),
        (
            "F3.md",
            good_s.replace("# F3\n", "# F3\ntext\n"),
            "text before the first section",
        ),
    ];
    for (file, body, want) in cases {
        let err = FINDINGS
            .parse_entry(file, body.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(err.contains(want), "{file}: got {err:?}, want {want:?}");
    }
    assert!(LOG.valid_name("2026-11-17-1432-k4"));
    assert!(!LOG.valid_name("2026-11-17-14-k4"));
    assert!(!LOG.valid_name(&format!("2026-11-17-1432-{}", "a".repeat(MAX_SLUG + 1))));
    // Multibyte UTF-8 character spanning byte index 10 must return None instead of panicking.
    assert!(!LOG.valid_name("2026-01-0é-0001-slug"));
}
