//! The store under the power-loss VFS (`forge-power-loss`): what each commit asks of the
//! disk, and what a power loss leaves of a new store and of a store renamed aside. Its own
//! test binary, because the VFS becomes the process's default SQLite VFS once installed.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use sw_power_loss::{DirSync, Loss, Syncs, cut, enroll, install, restore, syncs};
use sw_store::{ARTIFACTS, Catalogue, Opening, RecordType, Store, StoreError};

const NOTES: RecordType = RecordType {
    name: "notes",
    ddl: "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(r#"{"type": "object"}"#),
};

const CATALOGUE: Catalogue = Catalogue::new(&[NOTES, ARTIFACTS]);

/// Another build's catalogue, which this build's cannot read.
const OTHER: Catalogue = Catalogue::new(&[
    RecordType {
        name: "notes",
        ddl: "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, at TEXT) STRICT;",
        body_schema: Some(r#"{"type": "object"}"#),
    },
    ARTIFACTS,
]);

fn note_full(store: &mut Store, body: &str) {
    store
        .full(|tx| {
            tx.execute("INSERT INTO notes (body) VALUES (?1)", [body])?;
            Ok(())
        })
        .expect("the note is written");
}

fn note_normal(store: &mut Store, body: &str) {
    store
        .normal(|tx| {
            tx.execute("INSERT INTO notes (body) VALUES (?1)", [body])?;
            Ok(())
        })
        .expect("the note is written");
}

fn pragma(store: &mut Store, name: &str) -> i64 {
    store
        .full(|tx| {
            tx.pragma_query_value(None, name, |r| r.get(0))
                .map_err(StoreError::from)
        })
        .expect("the pragma is read")
}

/// F79: a `Full` commit asks for `SQLITE_SYNC_FULL`, which the `unix` VFS turns into
/// `F_FULLFSYNC` on the Mac and a plain `fdatasync` elsewhere. The flag comes from SQLite's
/// pager, not the platform, so the test holds on Linux as on the Mac. A `Normal` commit asks
/// for no sync at all.
#[test]
fn a_full_commit_asks_for_a_full_sync_and_a_normal_commit_for_none() {
    install().expect("install");
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = enroll(dir.path()).expect("enroll");
    let path = dir.path().join("s.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).expect("open");
    let wal = dir.path().join("s.db-wal");
    let before = syncs(&wal).unwrap_or_default();
    note_full(&mut store, "full");
    let after = syncs(&wal).expect("the VFS follows the WAL");
    assert_eq!(
        Syncs {
            normal: after.normal - before.normal,
            full: after.full - before.full,
            data_only: after.data_only - before.data_only,
        },
        Syncs {
            normal: 0,
            full: 1,
            data_only: 0
        },
        "one Full commit asks for one full sync of the WAL and no plain one"
    );
    note_normal(&mut store, "normal");
    assert_eq!(
        syncs(&wal).expect("the WAL"),
        after,
        "a Normal commit asks for no sync"
    );
    assert_eq!(pragma(&mut store, "fullfsync"), 1, "fullfsync is on");
    assert_eq!(
        pragma(&mut store, "checkpoint_fullfsync"),
        0,
        "checkpoint_fullfsync stays off: fullfsync already makes checkpoint syncs full"
    );
}

/// The losses below hold the store's files to what a power loss could leave; `cut` and
/// `restore` stand for the host losing power while the store is open.
fn power_loss(store: Store, path: &std::path::Path) {
    cut(path).expect("cut");
    drop(store);
    restore(path, Loss::Unsynced).expect("restore");
}

/// The VFS as the default, and the store's durable writes reporting to its model.
fn model() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        install().expect("install");
        sw_store::faults::observe(sw_store::faults::Observer {
            file_synced: sw_power_loss::file_synced,
            renamed: sw_power_loss::renamed,
            folder_synced: sw_power_loss::folder_synced,
        });
    });
}

fn bodies(store: &Store) -> Vec<String> {
    store
        .reader()
        .expect("reader")
        .prepare("SELECT body FROM notes ORDER BY id")
        .expect("select")
        .query_map([], |r| r.get(0))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("rows")
}

/// Under a VFS that never syncs a folder, only the store's own folder sync keeps a new store's
/// names: the database and its WAL are on the disk only once the folder is.
#[test]
fn a_new_store_and_its_first_commit_survive_a_power_loss_without_sqlites_folder_sync() {
    model();
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = sw_power_loss::enroll_with(dir.path(), DirSync::Ignored).expect("enroll");
    let path = dir.path().join("s.db");
    let (mut store, opening) = Store::open(&path, &CATALOGUE).expect("open");
    assert_eq!(opening, Opening::Created);
    note_full(&mut store, "acknowledged");
    power_loss(store, &path);
    let (store, opening) = Store::open(&path, &CATALOGUE).expect("reopen");
    assert_eq!(opening, Opening::Existing, "the store is still there");
    assert_eq!(bodies(&store), ["acknowledged"]);
}

/// The planted bug for the test above: the same store with its durable writes syncing
/// nothing is gone after the power loss.
#[test]
fn a_new_store_without_its_folder_sync_is_lost_under_a_vfs_that_never_syncs_one() {
    model();
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = sw_power_loss::enroll_with(dir.path(), DirSync::Ignored).expect("enroll");
    let _plant = sw_store::faults::skip_durable_syncs(dir.path());
    let path = dir.path().join("s.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).expect("open");
    note_full(&mut store, "acknowledged");
    power_loss(store, &path);
    let (_store, opening) = Store::open(&path, &CATALOGUE).expect("reopen");
    assert_eq!(
        opening,
        Opening::Created,
        "the store and its commit are gone"
    );
}

/// With the bundled SQLite's own folder sync, on the first sync of the WAL it opens, a new
/// store survives even with the store's folder syncs planted away: the hazard the finding
/// named does not happen with this SQLite.
#[test]
fn sqlites_own_folder_sync_already_keeps_a_new_store() {
    model();
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = sw_power_loss::enroll_with(dir.path(), DirSync::Sqlite).expect("enroll");
    let _plant = sw_store::faults::skip_durable_syncs(dir.path());
    let path = dir.path().join("s.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).expect("open");
    note_full(&mut store, "acknowledged");
    power_loss(store, &path);
    let (store, opening) = Store::open(&path, &CATALOGUE).expect("reopen");
    assert_eq!(opening, Opening::Existing);
    assert_eq!(bodies(&store), ["acknowledged"]);
}

/// A store this build cannot read goes aside, and the rename is on the disk before the new
/// store takes the name: after a power loss the old store is still aside and the new one, with
/// its first commit, still in place.
#[test]
fn a_store_renamed_aside_stays_aside_and_its_successor_survives_a_power_loss() {
    model();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("s.db");
    // Another build's store, there before the model starts: on the disk already.
    drop(Store::open(&path, &OTHER).expect("the other build's store"));
    let _enrolled = sw_power_loss::enroll_with(dir.path(), DirSync::Ignored).expect("enroll");
    let (mut store, opening) = Store::open(&path, &CATALOGUE).expect("open");
    let Opening::Replaced { aside } = opening else {
        panic!("{opening:?}");
    };
    note_full(&mut store, "acknowledged");
    power_loss(store, &path);
    assert!(aside.exists(), "the old store is still aside");
    let (store, opening) = Store::open(&path, &CATALOGUE).expect("reopen");
    assert_eq!(opening, Opening::Existing, "the new store keeps the name");
    assert_eq!(bodies(&store), ["acknowledged"]);
}

/// A store holding one note, turned to rollback-journal mode as `VACUUM INTO` writes a
/// snapshot, and the calls a write into it makes under the model, up to and including the
/// first database write, which comes once the journal is synced.
fn rollback_store(path: &std::path::Path) -> rusqlite::Connection {
    {
        let (mut store, _) = Store::open(path, &CATALOGUE).expect("open");
        note_full(&mut store, "kept");
    }
    let connection = rusqlite::Connection::open(path).expect("open");
    connection
        .pragma_update(None, "journal_mode", "DELETE")
        .expect("rollback mode");
    connection
}

/// F162: a store whose rollback journal is hot after a power loss is rolled back and opened, not
/// renamed aside as unreadable. A placed checkpoint export's snapshot is in rollback mode until
/// its first open turns it to WAL, and a power loss during that change left a hot journal. The
/// store judged its contents through a read-only connection, which cannot roll a journal back,
/// called the store unreadable, renamed it aside and opened an empty one in its place.
#[test]
fn a_store_with_a_hot_rollback_journal_is_rolled_back_not_renamed_aside() {
    model();
    // Count the calls in a twin store, to cut before the same write's database write.
    let twin = tempfile::tempdir().expect("dir");
    let _twin = enroll(twin.path()).expect("enroll");
    let connection = rollback_store(&twin.path().join("s.db"));
    let before = sw_power_loss::calls(twin.path()).expect("calls").len();
    connection
        .execute("INSERT INTO notes (body) VALUES ('cut')", [])
        .expect("the write");
    drop(connection);
    let calls = sw_power_loss::calls(twin.path()).expect("calls");
    let write = (before..calls.len())
        .find(|&i| {
            calls[i].file == sw_power_loss::FileKind::Database
                && calls[i].kind == sw_power_loss::CallKind::Write
        })
        .expect("the write reaches the database");
    assert!(
        calls[before..write]
            .iter()
            .any(|c| c.file == sw_power_loss::FileKind::Journal
                && c.kind == sw_power_loss::CallKind::Sync),
        "the journal is synced before the database is written: {:?}",
        &calls[before..write]
    );

    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = enroll(dir.path()).expect("enroll");
    let path = dir.path().join("s.db");
    let connection = rollback_store(&path);
    sw_power_loss::arm(dir.path(), write).expect("arm");
    let failed = connection.execute("INSERT INTO notes (body) VALUES ('cut')", []);
    assert!(failed.is_err(), "the write fails at the cut: {failed:?}");
    drop(connection);
    restore(&path, Loss::Unsynced).expect("restore");
    let journal = dir.path().join("s.db-journal");
    assert!(
        std::fs::metadata(&journal).is_ok_and(|m| m.len() > 0),
        "the power loss left a hot journal"
    );
    let (store, opening) = Store::open(&path, &CATALOGUE).expect("reopen");
    assert_eq!(
        opening,
        Opening::Existing,
        "the store is rolled back, not set aside"
    );
    assert_eq!(bodies(&store), ["kept"]);
}

#[test]
fn a_full_commit_survives_a_power_loss_and_a_normal_one_does_not() {
    install().expect("install");
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = enroll(dir.path()).expect("enroll");
    let path = dir.path().join("s.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).expect("open");
    note_full(&mut store, "full");
    note_normal(&mut store, "normal");
    power_loss(store, &path);
    let (store, opening) = Store::open(&path, &CATALOGUE).expect("reopen");
    assert_eq!(opening, sw_store::Opening::Existing);
    let bodies: Vec<String> = store
        .reader()
        .expect("reader")
        .prepare("SELECT body FROM notes ORDER BY id")
        .expect("select")
        .query_map([], |r| r.get(0))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(bodies, ["full"]);
}

/// Multi-fault durability test + planted-defect proof:
/// - Injects `EIO` (raw errno 5), `ENOSPC` (`StorageFull`), and failed `fsync` into `sw_store::durable`.
/// - Proves `Guarded<T>` surfaces every error loudly and keeps in-memory state matching disk.
/// - Proves that ignoring a `durable::replace` error (the planted bug #7 pattern) causes silent
///   in-memory/disk divergence that this eval catches.
#[test]
fn multi_fault_injection_and_planted_silent_drop_proof() {
    use std::collections::BTreeMap;
    use std::io;
    use std::sync::Mutex;

    use sw_store::{Guarded, GuardedError, durable};

    fn encode(m: &BTreeMap<String, String>) -> Result<Vec<u8>, String> {
        serde_json::to_vec_pretty(m).map_err(|e| e.to_string())
    }
    fn decode(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
        serde_json::from_slice(bytes).map_err(|e| e.to_string())
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let guarded_path = dir.path().join("guarded.json");
    let guarded =
        Guarded::<BTreeMap<String, String>>::load_or_default(guarded_path.clone(), encode, decode)
            .expect("load guarded");
    guarded
        .mutate(|m| {
            m.insert("host-a".to_owned(), "left".to_owned());
        })
        .expect("initial write succeeds");

    // Queue EIO, ENOSPC, and failed fsync in sequence, scoped to this test's directory.
    sw_store::faults::inject_next_io_error_under(dir.path(), io::Error::from_raw_os_error(5));
    sw_store::faults::inject_next_error_under(dir.path(), io::ErrorKind::StorageFull);
    sw_store::faults::inject_next_sync_error_under(dir.path(), io::Error::from_raw_os_error(5));

    for (label, peer, edge) in [
        ("EIO", "host-a", "right"),
        ("ENOSPC", "host-b", "top"),
        ("failed-fsync", "host-c", "bottom"),
    ] {
        let err = guarded
            .mutate(|m| {
                m.insert(peer.to_owned(), edge.to_owned());
            })
            .expect_err(&format!("{label} must surface loudly"));
        assert!(
            matches!(err, GuardedError::Persist { .. }),
            "{label}: expected Persist, got {err:?}"
        );
        let mem = guarded.read(Clone::clone);
        let disk = decode(&std::fs::read(&guarded_path).expect("read disk")).expect("decode disk");
        assert_eq!(
            mem, disk,
            "{label}: Guarded in-memory state must match disk after failed write"
        );
    }

    // Planted-defect proof: the buggy clone-then-drop(durable::replace) shape silently diverges
    // from disk when EIO hits, proving the eval distinguishes the fix from the defect.
    let buggy_path = dir.path().join("buggy.json");
    let buggy_state: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
    let save_buggy = |peer: &str, edge: &str| {
        let snapshot = {
            let mut m = buggy_state.lock().expect("lock");
            m.insert(peer.to_owned(), edge.to_owned());
            m.clone()
        };
        let bytes = encode(&snapshot).expect("encode");
        drop(durable::replace(&buggy_path, &bytes));
    };
    save_buggy("host-a", "left");
    sw_store::faults::inject_next_io_error_under(dir.path(), io::Error::from_raw_os_error(5));
    save_buggy("host-a", "right");
    let buggy_mem = buggy_state.lock().expect("lock").clone();
    let buggy_disk = decode(&std::fs::read(&buggy_path).expect("read buggy disk")).expect("decode");
    assert_ne!(
        buggy_mem, buggy_disk,
        "planted silent-drop defect must diverge from disk on EIO"
    );
    assert_eq!(buggy_mem.get("host-a").map(String::as_str), Some("right"));
    assert_eq!(buggy_disk.get("host-a").map(String::as_str), Some("left"));
}

/// Post-rename directory `fsync` failure must surface loudly AND keep `Guarded` aligned with
/// the already-renamed file on disk so a subsequent unrelated mutation does not clobber it.
#[test]
fn guarded_post_rename_folder_sync_failure_preserves_published_state() {
    use std::collections::BTreeMap;
    use std::io;

    use sw_store::{Guarded, GuardedError};

    fn encode(m: &BTreeMap<String, String>) -> Result<Vec<u8>, String> {
        serde_json::to_vec_pretty(m).map_err(|e| e.to_string())
    }
    fn decode(bytes: &[u8]) -> Result<BTreeMap<String, String>, String> {
        serde_json::from_slice(bytes).map_err(|e| e.to_string())
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("guarded.json");
    let guarded =
        Guarded::<BTreeMap<String, String>>::load_or_default(path.clone(), encode, decode)
            .expect("load guarded");
    guarded
        .mutate(|m| m.insert("host-a".to_owned(), "initial".to_owned()))
        .expect("initial write succeeds");

    sw_store::faults::inject_next_folder_sync_error_under(
        dir.path(),
        io::Error::from_raw_os_error(5),
    );
    let err = guarded
        .mutate(|m| m.insert("host-a".to_owned(), "published".to_owned()))
        .expect_err("post-rename folder fsync EIO must surface loudly");
    assert!(matches!(err, GuardedError::Persist { .. }), "{err:?}");

    let disk = decode(&std::fs::read(&path).expect("read disk")).expect("decode disk");
    assert_eq!(disk.get("host-a").map(String::as_str), Some("published"));
    assert_eq!(
        guarded.read(Clone::clone),
        disk,
        "in-memory state must match already-renamed file on disk"
    );

    guarded
        .mutate(|m| m.insert("host-b".to_owned(), "unrelated".to_owned()))
        .expect("subsequent unrelated write succeeds");
    let final_disk =
        decode(&std::fs::read(&path).expect("read final disk")).expect("decode final disk");
    assert_eq!(
        final_disk.get("host-a").map(String::as_str),
        Some("published"),
        "unrelated mutation must preserve already-published key"
    );
    assert_eq!(
        final_disk.get("host-b").map(String::as_str),
        Some("unrelated")
    );
    assert_eq!(guarded.read(Clone::clone), final_disk);
}
