//! The store on real files: creation, the lock, typed durability, the catalogue check and
//! the rename aside.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::Path;

use rusqlite::Connection;
use sw_store::{
    APPLICATION_ID, ARTIFACTS, Catalogue, Contents, Opening, RecordType, Store, StoreError,
    contents,
};

const NOTES: RecordType = RecordType {
    name: "notes",
    ddl: "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(r#"{"type": "object"}"#),
};

const NOTES_WIDER: RecordType = RecordType {
    name: "notes",
    ddl: "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, at TEXT) STRICT;",
    body_schema: Some(r#"{"type": "object"}"#),
};

const CATALOGUE: Catalogue = Catalogue::new(&[NOTES, ARTIFACTS]);
const CHANGED: Catalogue = Catalogue::new(&[NOTES_WIDER, ARTIFACTS]);

fn note(store: &mut Store, body: &str) {
    store
        .full(|tx| {
            tx.execute("INSERT INTO notes (body) VALUES (?1)", [body])?;
            Ok(())
        })
        .expect("the note is written");
}

fn count(store: &Store) -> i64 {
    store
        .reader()
        .expect("a reader")
        .query_row("SELECT count(*) FROM notes", [], |r| r.get(0))
        .expect("the notes are counted")
}

fn asides(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("the directory lists")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| n.contains(".unreadable-"))
        .collect();
    names.sort();
    names
}

#[test]
fn an_empty_store_gets_every_table_its_digests_and_the_forge_id() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let (store, opening) = Store::open(&path, &CATALOGUE).unwrap();
    assert_eq!(opening, Opening::Created);
    let reader = store.reader().unwrap();
    let id: i32 = reader
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .unwrap();
    assert_eq!(id, APPLICATION_ID);
    let mode: String = reader
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    let digest: String = reader
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema:notes'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(digest, NOTES.digest().unwrap().to_string());
    assert!(path.with_file_name("swd.db.lock").exists());
}

#[test]
fn the_artifacts_table_carries_its_lineage_from_the_first_store() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = Store::open(&dir.path().join("swd.db"), &CATALOGUE).unwrap();
    let reader = store.reader().unwrap();
    let mut statement = reader.prepare("PRAGMA table_info(artifacts)").unwrap();
    let columns: Vec<(String, bool)> = statement
        .query_map([], |r| Ok((r.get(1)?, r.get::<_, bool>(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(
        columns.contains(&("derived_from".to_string(), false)),
        "{columns:?}"
    );
}

#[test]
fn a_reopened_store_keeps_its_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    {
        let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
        note(&mut store, "kept");
    }
    let (store, opening) = Store::open(&path, &CATALOGUE).unwrap();
    assert_eq!(opening, Opening::Existing);
    assert_eq!(count(&store), 1);
}

#[test]
fn a_second_open_is_refused_while_the_first_holds_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let (first, _) = Store::open(&path, &CATALOGUE).unwrap();
    let refused = Store::open(&path, &CATALOGUE).unwrap_err();
    assert!(matches!(refused, StoreError::Locked { .. }), "{refused}");
    assert_eq!(refused.reason(), "SW_STORE_LOCKED");
    drop(first);
    Store::open(&path, &CATALOGUE).unwrap();
}

#[test]
fn each_transaction_commits_at_its_durability() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &CATALOGUE).unwrap();
    let full: i64 = store
        .full(|tx| Ok(tx.pragma_query_value(None, "synchronous", |r| r.get(0))?))
        .unwrap();
    let normal: i64 = store
        .normal(|tx| Ok(tx.pragma_query_value(None, "synchronous", |r| r.get(0))?))
        .unwrap();
    assert_eq!((full, normal), (2, 1));
}

#[test]
fn a_failed_transaction_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &CATALOGUE).unwrap();
    let failed = store.full(|tx| {
        tx.execute("INSERT INTO notes (body) VALUES ('lost')", [])?;
        tx.execute("INSERT INTO nowhere (body) VALUES ('x')", [])?;
        Ok(())
    });
    assert!(matches!(failed, Err(StoreError::Statement(_))));
    assert_eq!(count(&store), 0);
}

#[test]
fn a_reader_cannot_write() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = Store::open(&dir.path().join("swd.db"), &CATALOGUE).unwrap();
    let reader = store.reader().unwrap();
    assert!(
        reader
            .execute("INSERT INTO notes (body) VALUES ('x')", [])
            .is_err()
    );
}

#[test]
fn a_store_of_another_catalogue_is_renamed_aside_with_its_wal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    {
        let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
        note(&mut store, "older build");
    }
    let (store, opening) = Store::open(&path, &CHANGED).unwrap();
    let Opening::Replaced { aside } = opening else {
        panic!("{opening:?}");
    };
    assert!(aside.exists());
    assert_eq!(count(&store), 0, "the new store starts empty");
    let old = Connection::open(&aside).unwrap();
    let kept: i64 = old
        .query_row("SELECT count(*) FROM notes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, 1, "the old store is kept, never written again");
    drop(store);
    // A second rename aside in the same second does not overwrite the first.
    let (_, again) = Store::open(&path, &CATALOGUE).unwrap();
    assert!(matches!(again, Opening::Replaced { .. }));
    assert_eq!(
        asides(dir.path())
            .iter()
            .filter(|n| !n.ends_with("-wal") && !n.ends_with("-shm"))
            .count(),
        2
    );
}

#[test]
fn contents_says_what_open_would_do_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    assert_eq!(contents(&path, &CATALOGUE).unwrap(), Contents::Empty);
    assert!(!path.exists(), "reading the contents creates no file");
    {
        let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
        note(&mut store, "kept");
    }
    assert_eq!(contents(&path, &CATALOGUE).unwrap(), Contents::Ours);
    let before = std::fs::read(&path).unwrap();
    assert_eq!(contents(&path, &CHANGED).unwrap(), Contents::Unreadable);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the file is untouched"
    );
    assert!(asides(dir.path()).is_empty(), "nothing is renamed aside");
}

#[test]
fn a_file_that_is_not_a_database_is_renamed_aside() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    std::fs::write(&path, b"not a database, but long enough to be read as one").unwrap();
    let (_, opening) = Store::open(&path, &CATALOGUE).unwrap();
    assert!(matches!(opening, Opening::Replaced { .. }), "{opening:?}");
}

#[test]
fn a_store_from_before_the_application_id_is_renamed_aside() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client.db");
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE intents (key TEXT PRIMARY KEY) STRICT;")
        .unwrap();
    let (_, opening) = Store::open(&path, &CATALOGUE).unwrap();
    assert!(matches!(opening, Opening::Replaced { .. }), "{opening:?}");
}

#[test]
fn a_foreign_database_is_refused_and_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let foreign = Connection::open(&path).unwrap();
    foreign
        .execute_batch("PRAGMA application_id = 42; CREATE TABLE theirs (x INTEGER);")
        .unwrap();
    drop(foreign);
    let before = std::fs::read(&path).unwrap();
    let refused = Store::open(&path, &CATALOGUE).unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::Foreign {
                application_id: 42,
                ..
            }
        ),
        "{refused}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(asides(dir.path()).is_empty());
}

#[test]
fn a_catalogue_with_a_reserved_or_repeated_name_is_refused() {
    const META: RecordType = RecordType {
        name: "meta",
        ddl: "CREATE TABLE meta (x INTEGER) STRICT;",
        body_schema: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let reserved = Store::open(&dir.path().join("a.db"), &Catalogue::new(&[META])).unwrap_err();
    assert!(
        matches!(reserved, StoreError::Reserved { .. }),
        "{reserved}"
    );
    let repeated =
        Store::open(&dir.path().join("b.db"), &Catalogue::new(&[NOTES, NOTES])).unwrap_err();
    assert!(
        matches!(repeated, StoreError::Duplicate { .. }),
        "{repeated}"
    );
}

/// F61: a consistent copy of a live store. A second connection holds a write transaction
/// open while the copy is taken; the copy has every committed note and not the open one, it
/// opens as a store of the same catalogue, and a copy is never written over an existing file.
#[test]
fn a_snapshot_holds_every_committed_transaction_and_none_in_flight() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
    note(&mut store, "sealed");
    note(&mut store, "after the seal");
    let other = Connection::open(&path).unwrap();
    other
        .execute_batch("BEGIN IMMEDIATE; INSERT INTO notes (body) VALUES ('in flight');")
        .unwrap();
    let dest = dir.path().join("copy").join("store.db");
    std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
    let size = store.reader().unwrap().snapshot_into(&dest).unwrap();
    assert_eq!(size, std::fs::metadata(&dest).unwrap().len());
    assert!(
        !dest.with_extension("partial").exists(),
        "no partial copy is left"
    );
    other.execute_batch("COMMIT").unwrap();
    drop(store);
    let (copy, _) = Store::open(&dest, &CATALOGUE).unwrap();
    let bodies: Vec<String> = copy
        .reader()
        .unwrap()
        .prepare("SELECT body FROM notes ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(bodies, ["sealed", "after the seal"]);
    let (store, _) = Store::open(&path, &CATALOGUE).unwrap();
    assert!(
        store.reader().unwrap().snapshot_into(&dest).is_err(),
        "never over a file"
    );
}

#[test]
fn a_digest_covers_the_ddl_and_the_body_schema() {
    let base = NOTES.digest().unwrap();
    assert_ne!(base, NOTES_WIDER.digest().unwrap());
    let other_schema = RecordType {
        body_schema: Some(r#"{"type": "array"}"#),
        ..NOTES
    };
    assert_ne!(base, other_schema.digest().unwrap());
    let same_schema_reformatted = RecordType {
        body_schema: Some(r#"{ "type" : "object" }"#),
        ..NOTES
    };
    assert_eq!(base, same_schema_reformatted.digest().unwrap());
}

#[test]
fn an_auxiliary_table_migrates_existing_stores_additively_and_reopens_cleanly() {
    const DDL: &str = "CREATE TABLE IF NOT EXISTS notes_index (
        id INTEGER PRIMARY KEY,
        body TEXT NOT NULL
    ) STRICT;";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    // Open as an existing pre-auxiliary store and write canonical rows.
    {
        let (mut store, opening) = Store::open(&path, &CATALOGUE).unwrap();
        assert_eq!(opening, Opening::Created);
        note(&mut store, "first");
        note(&mut store, "second");
    }
    // Reopen and add the auxiliary table with backfill in one full transaction.
    {
        let (mut store, opening) = Store::open(&path, &CATALOGUE).unwrap();
        assert_eq!(opening, Opening::Existing);
        let created = store
            .ensure_auxiliary("notes_index", DDL, |tx| {
                tx.execute(
                    "INSERT OR IGNORE INTO notes_index (id, body) SELECT id, body FROM notes",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(created, "first registration creates and backfills");
        let second = store
            .ensure_auxiliary("notes_index", DDL, |_| {
                panic!("populate must not run twice");
            })
            .unwrap();
        assert!(!second, "second call is a no-op");
    }
    // Reopen again: contents and Store::open treat the store as Ours/Existing.
    assert_eq!(contents(&path, &CATALOGUE).unwrap(), Contents::Ours);
    let (store, opening) = Store::open(&path, &CATALOGUE).unwrap();
    assert_eq!(opening, Opening::Existing);
    assert!(asides(dir.path()).is_empty(), "nothing renamed aside");
    let indexed: i64 = store
        .reader()
        .unwrap()
        .query_row("SELECT count(*) FROM notes_index", [], |r| r.get(0))
        .unwrap();
    assert_eq!(indexed, 2, "backfilled rows survive reopen");
    drop(store);
    // Reserved names are refused.
    let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
    let err = store
        .ensure_auxiliary("meta", "SELECT 1;", |_| Ok(()))
        .unwrap_err();
    assert!(matches!(err, StoreError::Reserved { record: "meta" }));
    let err = store
        .ensure_auxiliary("sqlite_extra", "SELECT 1;", |_| Ok(()))
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::Reserved {
            record: "sqlite_extra"
        }
    ));
}

#[test]
fn an_unregistered_extra_table_is_still_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    {
        let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
        store
            .full(|tx| {
                tx.execute_batch("CREATE TABLE stray (x INTEGER) STRICT;")?;
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(contents(&path, &CATALOGUE).unwrap(), Contents::Unreadable);
}

#[test]
fn rename_aside_preserves_non_empty_wal_and_cleans_up_shm_debris() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    {
        let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
        note(&mut store, "in-wal");
    }
    // Simulate a crash leaving both a non-empty -wal (by copying a WAL or writing bytes) and a
    // stale -shm sidecar beside the database before an incompatible open.
    let wal_path = dir.path().join("swd.db-wal");
    let shm_path = dir.path().join("swd.db-shm");
    std::fs::write(&wal_path, b"wal-bytes").unwrap();
    std::fs::write(&shm_path, b"shm-index").unwrap();

    let (store, opening) = Store::open(&path, &CHANGED).unwrap();
    let Opening::Replaced { aside } = opening else {
        panic!("expected Replaced, got {opening:?}");
    };
    let aside_wal = {
        let mut s = aside.as_os_str().to_os_string();
        s.push("-wal");
        std::path::PathBuf::from(s)
    };
    let aside_shm = {
        let mut s = aside.as_os_str().to_os_string();
        s.push("-shm");
        std::path::PathBuf::from(s)
    };
    assert!(aside.exists(), "authoritative store must be preserved");
    assert_eq!(
        std::fs::read(&aside_wal).unwrap(),
        b"wal-bytes",
        "non-empty -wal must move beside the archived store"
    );
    assert!(
        !aside_shm.exists(),
        "transient -shm must not be left orphaned beside the archived store"
    );
    drop(store);
    assert!(
        !aside_shm.exists(),
        "transient -shm must stay absent after closing new store"
    );
}

#[test]
fn open_rebuildable_replaces_stale_cache_without_unreadable_or_sidecar_debris() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.replicas.db");
    {
        let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
        note(&mut store, "cached");
    }
    // Simulate leftover -wal and -shm sidecars from an older cache schema.
    std::fs::write(dir.path().join("swd.replicas.db-wal"), b"stale-wal").unwrap();
    std::fs::write(dir.path().join("swd.replicas.db-shm"), b"stale-shm").unwrap();

    let (store, opening) = Store::open_rebuildable(&path, &CHANGED).unwrap();
    assert_eq!(opening, sw_store::CacheOpening::Rebuilt);
    assert_eq!(count(&store), 0, "rebuilt cache starts empty");
    assert!(
        asides(dir.path()).is_empty(),
        "rebuildable cache must not leave .unreadable-* debris: {:?}",
        asides(dir.path())
    );
    drop(store);
    let remaining: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !remaining.iter().any(|n| n.contains(".unreadable-")),
        "no .unreadable-* files: {remaining:?}"
    );

    // Foreign SQLite databases are still refused and left untouched.
    let foreign_path = dir.path().join("foreign.db");
    {
        let conn = Connection::open(&foreign_path).unwrap();
        conn.execute_batch("PRAGMA application_id = 42; CREATE TABLE theirs (x INTEGER);")
            .unwrap();
    }
    let before = std::fs::read(&foreign_path).unwrap();
    let err = Store::open_rebuildable(&foreign_path, &CATALOGUE).unwrap_err();
    assert!(matches!(
        err,
        StoreError::Foreign {
            application_id: 42,
            ..
        }
    ));
    assert_eq!(std::fs::read(&foreign_path).unwrap(), before);
}

#[test]
fn open_rebuildable_rebuilds_when_hot_journal_rollback_fails_and_preserves_foreign_db() {
    let dir = tempfile::tempdir().unwrap();

    // Corrupt database + non-empty corrupt rollback journal causes roll_back_hot_journal to
    // fail with StoreError::Sqlite; open_rebuildable must cleanly rebuild rather than fail.
    let corrupt = dir.path().join("corrupt.replicas.db");
    std::fs::write(&corrupt, b"not a valid sqlite database at all").unwrap();
    std::fs::write(
        dir.path().join("corrupt.replicas.db-journal"),
        b"corrupt-hot-journal",
    )
    .unwrap();

    let (store, opening) = Store::open_rebuildable(&corrupt, &CATALOGUE).unwrap();
    assert_eq!(opening, sw_store::CacheOpening::Rebuilt);
    assert_eq!(count(&store), 0);
    assert!(
        !dir.path().join("corrupt.replicas.db-journal").exists(),
        "stale hot journal must be removed during rebuild"
    );
    drop(store);

    // A foreign SQLite database accompanied by a corrupt hot journal must still be refused
    // untouched with StoreError::Foreign.
    let foreign = dir.path().join("foreign-hot.db");
    {
        let conn = Connection::open(&foreign).unwrap();
        conn.execute_batch("PRAGMA application_id = 99; CREATE TABLE theirs (x INTEGER);")
            .unwrap();
    }
    let before = std::fs::read(&foreign).unwrap();
    // Write garbage > 512 bytes with SQLite journal magic header so SQLite attempts rollback
    // and fails with SQLITE_CORRUPT / SQLITE_NOTADB.
    let mut bad_journal = vec![0xd9u8, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    bad_journal.resize(1024, 0xff);
    std::fs::write(dir.path().join("foreign-hot.db-journal"), &bad_journal).unwrap();

    let err = Store::open_rebuildable(&foreign, &CATALOGUE).unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::Foreign {
                application_id: 99,
                ..
            }
        ),
        "expected Foreign(99), got {err:?}"
    );
    assert_eq!(std::fs::read(&foreign).unwrap(), before);
}

/// F206: fresh stores open with `auto_vacuum = 2` (`INCREMENTAL`), bounded `reclaim_pages`
/// returns freed artifact pages to the OS without a full blocking `VACUUM`, and legacy
/// `auto_vacuum = 0` stores remain safe no-ops under `reclaim_pages`.
#[test]
fn fresh_store_opens_with_incremental_auto_vacuum_and_reclaims_freed_artifact_pages() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let (mut store, opening) = Store::open(&path, &CATALOGUE).unwrap();
    assert_eq!(opening, Opening::Created);

    let reader = store.reader().unwrap();
    let auto_vacuum: i64 = reader
        .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
        .unwrap();
    assert_eq!(
        auto_vacuum, 2,
        "fresh Store must open with auto_vacuum = INCREMENTAL (2)"
    );
    assert_eq!(
        store.reclaim_pages(256).unwrap(),
        0,
        "reclaim_pages is a no-op when freelist is empty"
    );

    // Insert 16 x 128 KiB (~2 MiB) of retained artifact blobs and checkpoint WAL into swd.db.
    let blob = vec![0xABu8; 128 * 1024];
    store
        .full(|tx| {
            for i in 0..16 {
                tx.execute(
                    "INSERT INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner, derived_from)
                     VALUES (?1, ?2, ?3, 'application/json', ?4, ?5, '2026-12-06T00:00:00Z', 'dmn_1', NULL)",
                    rusqlite::params![
                        format!("ev_{i:04}"),
                        "op_1",
                        format!("sha256:{i:064x}"),
                        i64::try_from(blob.len()).unwrap(),
                        &blob,
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
        .unwrap();
    let size_peak = std::fs::metadata(&path).unwrap().len();
    assert!(
        size_peak > 2 * 1024 * 1024,
        "expected swd.db > 2 MiB after artifact writes, got {size_peak} bytes"
    );

    // Delete all 16 artifacts; freed pages enter the freelist until reclaim_pages runs.
    store
        .full(|tx| {
            tx.execute("DELETE FROM artifacts", [])?;
            Ok(())
        })
        .unwrap();

    // Bounded pass: reclaim at most 64 pages first, then reclaim the rest.
    let first_pass = store.reclaim_pages(64).unwrap();
    assert!(
        (1..=64).contains(&first_pass),
        "expected bounded pass to reclaim 1..=64 pages, got {first_pass}"
    );
    let rest_pass = store.reclaim_pages(16_384).unwrap();
    assert!(
        first_pass + rest_pass >= 400,
        "expected >= 400 total reclaimed pages (~1.6 MiB+), got {}",
        first_pass + rest_pass
    );

    let free_after: i64 = reader
        .pragma_query_value(None, "freelist_count", |r| r.get(0))
        .unwrap();
    assert_eq!(free_after, 0, "all freed pages reclaimed");
    drop(reader);
    let size_after = std::fs::metadata(&path).unwrap().len();
    assert!(
        size_after < size_peak / 4,
        "expected swd.db to shrink below 25% of peak ({size_peak}B), got {size_after}B"
    );

    // Rebuildable cache stores also open with auto_vacuum = INCREMENTAL (2).
    let cache_path = dir.path().join("swd.replicas.db");
    let (cache, cache_opening) = Store::open_rebuildable(&cache_path, &CATALOGUE).unwrap();
    assert_eq!(cache_opening, sw_store::CacheOpening::Created);
    let cache_av: i64 = cache
        .reader()
        .unwrap()
        .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
        .unwrap();
    assert_eq!(cache_av, 2);
}

#[test]
fn enable_incremental_vacuum_migrates_legacy_store_and_preserves_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let blob = vec![0xCDu8; 128 * 1024];

    // Create a legacy auto_vacuum = 0 store with deleted artifacts and one surviving note/artifact.
    let mut store = {
        let (store, _) = Store::open(&path, &CATALOGUE).unwrap();
        drop(store);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA auto_vacuum = NONE; VACUUM;")
            .unwrap();
        let av: i64 = conn
            .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
            .unwrap();
        assert_eq!(av, 0, "fixture must start as legacy auto_vacuum = 0");
        drop(conn);
        let (store, opening) = Store::open(&path, &CATALOGUE).unwrap();
        assert_eq!(opening, Opening::Existing);
        store
    };
    // Warm the cached reader handle to verify enable_incremental_vacuum closes it before VACUUM.
    let cached_av: i64 = store
        .with_reader(|c| Ok(c.pragma_query_value(None, "auto_vacuum", |r| r.get(0))?))
        .unwrap();
    assert_eq!(cached_av, 0);

    note(&mut store, "surviving-note");
    store
        .full(|tx| {
            for i in 0..16 {
                tx.execute(
                    "INSERT INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner, derived_from)
                     VALUES (?1, ?2, ?3, 'application/json', ?4, ?5, '2026-12-06T00:00:00Z', 'dmn_1', NULL)",
                    rusqlite::params![
                        format!("ev_leg_{i:04}"),
                        "op_1",
                        format!("sha256:{i:064x}"),
                        i64::try_from(blob.len()).unwrap(),
                        &blob,
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    store
        .full(|tx| {
            tx.execute("DELETE FROM artifacts WHERE ref != 'ev_leg_0000'", [])?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store.reclaim_pages(16_384).unwrap(),
        0,
        "reclaim_pages is a no-op before migrating auto_vacuum = 0"
    );

    let report = store.enable_incremental_vacuum().unwrap();
    assert_eq!(report.auto_vacuum_before, 0);
    assert_eq!(report.auto_vacuum_after, 2);
    assert!(
        report.bytes_after < report.bytes_before / 2,
        "expected legacy store to shrink below 50%: {report:?}"
    );
    assert!(
        report.freed_pages >= 300,
        "expected >= 300 freed pages: {report:?}"
    );

    // Remaining note and artifact survive intact.
    assert_eq!(count(&store), 1);
    let kept_bytes: i64 = store
        .with_reader(|c| {
            Ok(c.query_row(
                "SELECT length(body) FROM artifacts WHERE ref = 'ev_leg_0000'",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(kept_bytes, i64::try_from(blob.len()).unwrap());

    // Future deletions reclaim incrementally without VACUUM.
    store
        .full(|tx| {
            tx.execute("DELETE FROM artifacts WHERE ref = 'ev_leg_0000'", [])?;
            Ok(())
        })
        .unwrap();
    let reclaimed = store.reclaim_pages(16_384).unwrap();
    assert!(
        reclaimed >= 20,
        "expected incremental reclaim after migration, got {reclaimed}"
    );
}

#[test]
fn enable_incremental_vacuum_drains_existing_incremental_store_freelist() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inc.db");
    let blob = vec![0xEFu8; 128 * 1024];
    let (mut store, opening) = Store::open(&path, &CATALOGUE).unwrap();
    assert_eq!(opening, Opening::Created);
    store
        .full(|tx| {
            for i in 0..12 {
                tx.execute(
                    "INSERT INTO artifacts (ref, operation, content, format, bytes, body, retained_at, owner, derived_from)
                     VALUES (?1, ?2, ?3, 'application/json', ?4, ?5, '2026-12-06T00:00:00Z', 'dmn_1', NULL)",
                    rusqlite::params![
                        format!("ev_inc_{i:04}"),
                        "op_1",
                        format!("sha256:{i:064x}"),
                        i64::try_from(blob.len()).unwrap(),
                        &blob,
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();
    // Warm reader handle and delete all rows so freelist fills.
    let _ = store
        .with_reader(|c| {
            Ok(c.query_row("SELECT count(*) FROM artifacts", [], |r| r.get::<_, i64>(0))?)
        })
        .unwrap();
    store
        .full(|tx| {
            tx.execute("DELETE FROM artifacts", [])?;
            Ok(())
        })
        .unwrap();

    let report = store.enable_incremental_vacuum().unwrap();
    assert_eq!(report.auto_vacuum_before, 2);
    assert_eq!(report.auto_vacuum_after, 2);
    assert!(
        report.bytes_after < report.bytes_before / 3,
        "expected incremental store to shrink below 33%: {report:?}"
    );
    assert!(
        report.freed_pages >= 250,
        "expected >= 250 freed pages: {report:?}"
    );
    let free_after: i64 = store
        .with_reader(|c| Ok(c.pragma_query_value(None, "freelist_count", |r| r.get(0))?))
        .unwrap();
    assert_eq!(free_after, 0);
}

#[test]
fn open_existing_refuses_missing_empty_unreadable_and_locked_without_mutating() {
    let dir = tempfile::tempdir().unwrap();

    // Missing file: refused without creating the file.
    let missing = dir.path().join("missing.db");
    let err = Store::open_existing(&missing, &CATALOGUE).unwrap_err();
    assert_eq!(err.reason(), "SW_STORE_FAILED");
    assert!(
        !missing.exists(),
        "open_existing must not create missing DB"
    );

    // Empty file: refused without initializing tables.
    let empty = dir.path().join("empty.db");
    std::fs::write(&empty, []).unwrap();
    let err = Store::open_existing(&empty, &CATALOGUE).unwrap_err();
    assert_eq!(err.reason(), "SW_STORE_FAILED");
    assert_eq!(std::fs::metadata(&empty).unwrap().len(), 0);

    // Unreadable file: refused without renaming aside.
    let bad = dir.path().join("bad.db");
    std::fs::write(&bad, b"corrupt bytes").unwrap();
    let err = Store::open_existing(&bad, &CATALOGUE).unwrap_err();
    assert_eq!(err.reason(), "SW_STORE_FAILED");
    assert!(bad.exists());
    assert!(asides(dir.path()).is_empty());

    // Locked existing store: refused with SW_STORE_LOCKED and contents untouched.
    let live = dir.path().join("live.db");
    {
        let (mut store, _) = Store::open(&live, &CATALOGUE).unwrap();
        note(&mut store, "keep-me");
        let err = Store::open_existing(&live, &CATALOGUE).unwrap_err();
        assert_eq!(err.reason(), "SW_STORE_LOCKED");
    }
    let reopened = Store::open_existing(&live, &CATALOGUE).unwrap();
    assert_eq!(count(&reopened), 1);
}

#[test]
fn enable_incremental_vacuum_fails_loudly_when_wal_checkpoint_is_busy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("busy.db");
    let (mut store, opening) = Store::open(&path, &CATALOGUE).unwrap();
    assert_eq!(opening, Opening::Created);
    note(&mut store, "before-reader");

    // Hold an open read transaction on an external connection so WAL truncation is blocked.
    let external = Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    external
        .execute_batch("BEGIN; SELECT count(*) FROM notes;")
        .unwrap();

    // Commit a new write to the WAL after the reader snapshot started.
    note(&mut store, "after-reader");

    let err = store.enable_incremental_vacuum().unwrap_err();
    assert_eq!(err.reason(), "SW_STORE_FAILED");
    assert!(
        err.to_string().contains("busy="),
        "expected explicit busy checkpoint error, got: {err}"
    );

    // Dropping the reader allows truncation to succeed cleanly.
    external.execute_batch("COMMIT;").unwrap();
    drop(external);
    let report = store.enable_incremental_vacuum().unwrap();
    assert_eq!(report.auto_vacuum_after, 2);
}
