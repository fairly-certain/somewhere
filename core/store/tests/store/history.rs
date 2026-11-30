//! A store's history from the cut (finding F81): an optional addition keeps a store, a
//! retired shape is converted on read through one reader with no row rewritten, and a store
//! a newer build wrote is refused and left as it is.

use sw_store::{
    Addition, Catalogue, Contents, History, Opening, RecordType, Retired, Store, StoreError,
    contents,
};

/// The cut's shape: a note's text.
const NOTES: RecordType = RecordType {
    name: "notes",
    ddl: "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(
        r#"{"type":"object","additionalProperties":false,"required":["text"],"properties":{"text":{"type":"string"}}}"#,
    ),
};

/// A shape that renames the member: incompatible with the cut's.
const RENAMED: RecordType = RecordType {
    name: "notes",
    ddl: "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(
        r#"{"type":"object","additionalProperties":false,"required":["note"],"properties":{"note":{"type":"string"}}}"#,
    ),
};

const CUT: Catalogue = Catalogue::new(&[NOTES]);

const COLOUR: &[Addition] = &[Addition {
    record: "notes",
    path: "/properties",
    member: "colour",
}];

/// A build that adds the optional member `colour`.
const ADDED: Catalogue = Catalogue::with_history(
    &[NOTES],
    History {
        additions: COLOUR,
        retired: &[],
    },
);

fn write(store: &mut Store, body: &str) {
    store
        .full(|tx| {
            tx.execute("INSERT INTO notes (body) VALUES (?1)", [body])?;
            Ok(())
        })
        .expect("written");
}

fn bodies(store: &Store) -> Vec<(i64, String)> {
    let reader = store.reader().expect("a reader");
    let mut statement = reader
        .prepare("SELECT id, body FROM notes ORDER BY id")
        .expect("a statement");
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("read")
}

/// The files beside the store, so a test sees that nothing was set aside.
fn beside(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("a directory")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("unreadable"))
        .collect();
    names.sort();
    names
}

#[test]
fn an_optional_addition_keeps_a_store_and_an_older_build_then_refuses_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("notes.db");
    {
        let (mut store, opening) = Store::open(&path, &CUT).expect("the cut's store");
        assert_eq!(opening, Opening::Created);
        write(&mut store, r#"{"text":"before the addition"}"#);
    }
    assert_eq!(contents(&path, &ADDED).expect("read"), Contents::Kept);
    {
        let (mut store, opening) = Store::open(&path, &ADDED).expect("kept");
        assert_eq!(
            opening,
            Opening::Kept,
            "an optional addition keeps the store"
        );
        write(
            &mut store,
            r#"{"text":"after the addition","colour":"green"}"#,
        );
        assert_eq!(bodies(&store).len(), 2, "the earlier row is still there");
    }
    {
        let (_, opening) = Store::open(&path, &ADDED).expect("reopened");
        assert_eq!(opening, Opening::Existing);
    }
    // The downgrade rule: the build without the member refuses the store and leaves it.
    assert_eq!(contents(&path, &CUT).expect("read"), Contents::Newer);
    let refused = Store::open(&path, &CUT).expect_err("a newer store");
    assert!(matches!(refused, StoreError::Newer { .. }), "{refused}");
    assert_eq!(refused.reason(), "SW_STORE_NEWER");
    assert!(beside(dir.path()).is_empty(), "nothing set aside");
    let (store, _) = Store::open(&path, &ADDED).expect("the newer build still opens it");
    assert_eq!(bodies(&store).len(), 2, "nothing was lost or rewritten");
}

/// The one reader of the retired shape: a row of it holds `text`, which the current shape
/// calls `note`.
fn read_note(body: &str, retired: bool) -> String {
    let value: serde_json::Value = serde_json::from_str(body).expect("JSON");
    let member = if retired { "text" } else { "note" };
    value[member].as_str().expect("the member").to_owned()
}

#[test]
fn a_retired_shape_is_converted_on_read_and_no_row_is_rewritten() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("notes.db");
    {
        let (mut store, _) = Store::open(&path, &CUT).expect("the cut's store");
        write(&mut store, r#"{"text":"written in the cut's shape"}"#);
    }
    let cut_digest: &'static str = Box::leak(
        NOTES
            .digest()
            .expect("a digest")
            .to_string()
            .into_boxed_str(),
    );
    let retired: &'static [Retired] = Box::leak(Box::new([Retired {
        record: "notes",
        digest: cut_digest,
    }]));
    let renamed: &'static [RecordType] = &[RENAMED];
    let converting = Catalogue::with_history(
        renamed,
        History {
            additions: &[],
            retired,
        },
    );
    assert_eq!(
        contents(&path, &converting).expect("read"),
        Contents::Converted
    );
    {
        let (mut store, opening) = Store::open(&path, &converting).expect("converted");
        assert_eq!(opening, Opening::Converted);
        let boundary = store.retired_rows("notes").expect("the boundary");
        assert_eq!(boundary, [(cut_digest.to_owned(), 1)]);
        write(&mut store, r#"{"note":"written in the new shape"}"#);
        let rows = bodies(&store);
        assert_eq!(
            rows[0].1, r#"{"text":"written in the cut's shape"}"#,
            "the old row is as it was written"
        );
        let read: Vec<String> = rows
            .iter()
            .map(|(id, body)| read_note(body, *id <= boundary[0].1))
            .collect();
        assert_eq!(
            read,
            ["written in the cut's shape", "written in the new shape"]
        );
    }
    let (store, opening) = Store::open(&path, &converting).expect("reopened");
    assert_eq!(opening, Opening::Existing);
    assert_eq!(
        store.retired_rows("notes").expect("kept"),
        [(cut_digest.to_owned(), 1)]
    );
    drop(store);
    // A build of the retired shape finds a store that retired it: a newer one.
    assert_eq!(contents(&path, &CUT).expect("read"), Contents::Newer);
    assert!(beside(dir.path()).is_empty(), "nothing set aside");
}

#[test]
fn a_shape_the_build_neither_writes_nor_reads_is_set_aside_as_before_the_cut() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("notes.db");
    {
        let (mut store, _) = Store::open(&path, &CUT).expect("the cut's store");
        write(&mut store, r#"{"text":"before"}"#);
    }
    let other = Catalogue::new(&[RENAMED]);
    assert_eq!(contents(&path, &other).expect("read"), Contents::Unreadable);
    let (_, opening) = Store::open(&path, &other).expect("replaced");
    assert!(matches!(opening, Opening::Replaced { .. }));
}
