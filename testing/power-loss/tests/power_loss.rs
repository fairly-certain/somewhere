//! The model against SQLite itself: a commit under `synchronous=FULL` survives a power loss
//! in the model, a commit under `synchronous=NORMAL` does not, and a process that stops
//! without a power loss loses neither. These pin the model to SQLite's documented WAL
//! behaviour ("Writers sync the WAL on every transaction commit if PRAGMA synchronous is set
//! to FULL but omit this sync if PRAGMA synchronous is set to NORMAL", wal.html), so a model
//! that dropped too much or too little fails here first.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::Path;

use rusqlite::Connection;
use sw_power_loss::{Loss, cut, enroll, install, restore, syncs};

fn open(path: &Path) -> Connection {
    let connection = Connection::open(path).expect("open");
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .expect("WAL");
    connection
}

fn insert(connection: &Connection, synchronous: &str, value: &str) {
    connection
        .pragma_update(None, "synchronous", synchronous)
        .expect("synchronous");
    connection
        .execute("INSERT INTO t (v) VALUES (?1)", [value])
        .expect("insert");
}

fn rows(path: &Path) -> Vec<String> {
    let connection = open(path);
    let check: String = connection
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .expect("integrity_check");
    assert_eq!(check, "ok", "the store is intact after the power loss");
    let mut statement = connection
        .prepare("SELECT v FROM t ORDER BY id")
        .expect("select");
    statement
        .query_map([], |r| r.get(0))
        .expect("rows")
        .collect::<Result<_, _>>()
        .expect("rows")
}

/// A store with table `t` created and synced, and a `FULL` row and then a `NORMAL` row
/// committed, its connection still open.
fn store(path: &Path) -> Connection {
    let connection = open(path);
    connection
        .pragma_update(None, "synchronous", "FULL")
        .expect("synchronous");
    connection
        .execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL)")
        .expect("create");
    insert(&connection, "FULL", "full");
    insert(&connection, "NORMAL", "normal");
    connection
}

#[test]
fn a_full_commit_survives_a_power_loss_and_a_normal_one_does_not() {
    install().expect("install");
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = enroll(dir.path()).expect("enroll");
    let path = dir.path().join("s.db");
    let connection = store(&path);
    let wal = dir.path().join("s.db-wal");
    let before = syncs(&wal).expect("the model follows the WAL");
    assert!(
        before.normal + before.full > 0,
        "the FULL commits synced the WAL"
    );
    cut(&path).expect("cut");
    // Closing runs SQLite's last checkpoint, which would sync the NORMAL row into the
    // database file. After the cut it never reaches the disk.
    drop(connection);
    let restored = restore(&path, Loss::Unsynced).expect("restore");
    let lost = restored.lost();
    assert!(
        lost > 0,
        "the NORMAL commit's frames were lost: {restored:?}"
    );
    assert_eq!(rows(&path), ["full"]);
}

#[test]
fn a_stopped_process_without_a_power_loss_loses_nothing() {
    install().expect("install");
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = enroll(dir.path()).expect("enroll");
    let path = dir.path().join("s.db");
    drop(store(&path));
    assert_eq!(rows(&path), ["full", "normal"]);
}

#[test]
fn a_reordered_loss_keeps_every_full_commit_and_an_intact_store() {
    install().expect("install");
    let mut normal_survived = 0;
    for seed in 0..32 {
        let dir = tempfile::tempdir().expect("dir");
        let _enrolled = enroll(dir.path()).expect("enroll");
        let path = dir.path().join("s.db");
        let connection = store(&path);
        // Unsynced writes of several sizes after the FULL row.
        for i in 0..8 {
            insert(&connection, "NORMAL", &"x".repeat(100 * (i + 1)));
        }
        cut(&path).expect("cut");
        drop(connection);
        restore(&path, Loss::Reordered { seed }).expect("restore");
        let rows = rows(&path);
        assert_eq!(
            rows.first().map(String::as_str),
            Some("full"),
            "seed {seed}"
        );
        if rows.len() > 1 {
            normal_survived += 1;
        }
    }
    // Which unsynced frames survive changes with the seed. A commit survives only with
    // every frame before it, so some seeds keep a NORMAL row and some keep none.
    assert!(normal_survived > 0, "no seed kept an unsynced commit");
}

#[test]
fn a_cut_before_a_commits_sync_fails_the_commit_and_loses_it() {
    install().expect("install");
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = enroll(dir.path()).expect("enroll");
    let path = dir.path().join("s.db");
    drop(store(&path));
    // Count the calls one FULL commit makes, then cut before its WAL sync in a second store
    // that has made the same calls.
    let counted = sw_power_loss::calls(dir.path()).expect("calls").len();
    let connection = open(&path);
    insert(&connection, "FULL", "counted");
    let calls = sw_power_loss::calls(dir.path()).expect("calls");
    let sync = (counted..calls.len())
        .find(|&i| {
            calls[i].kind == sw_power_loss::CallKind::Sync
                && calls[i].file == sw_power_loss::FileKind::Wal
        })
        .expect("the FULL commit syncs the WAL");
    drop(connection);
    let again = tempfile::tempdir().expect("dir");
    let _enrolled = enroll(again.path()).expect("enroll");
    let path = again.path().join("s.db");
    drop(store(&path));
    sw_power_loss::arm(again.path(), sync).expect("arm");
    let connection = open(&path);
    connection
        .pragma_update(None, "synchronous", "FULL")
        .expect("synchronous");
    let failed = connection.execute("INSERT INTO t (v) VALUES ('cut')", []);
    assert!(failed.is_err(), "the commit fails at the cut: {failed:?}");
    assert!(sw_power_loss::is_cut(&path));
    assert_eq!(
        sw_power_loss::cut_at(again.path()).expect("cut"),
        sw_power_loss::CutAt::Fired(sync)
    );
    drop(connection);
    let restored = restore(&path, Loss::Unsynced).expect("restore");
    assert!(restored.lost() > 0);
    assert!(!sw_power_loss::is_cut(&path));
    assert_eq!(rows(&path), ["full", "normal"]);
}

/// A store in a folder under an enrolled one, such as the snapshot a checkpoint export writes
/// into the exports folder beside the stores, is not followed: none of its calls is numbered,
/// so no cut can fall inside it, and a power loss under the enrolled folder leaves it alone.
#[test]
fn a_store_in_a_folder_under_an_enrolled_one_is_not_followed() {
    install().expect("install");
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = enroll(dir.path()).expect("enroll");
    let nested = dir.path().join("exports");
    std::fs::create_dir(&nested).expect("mkdir");
    let path = nested.join("s.db");
    drop(store(&path));
    assert!(sw_power_loss::calls(dir.path()).expect("calls").is_empty());
    assert!(cut(&path).is_err(), "its folder is not enrolled");
    assert_eq!(rows(&path), ["full", "normal"]);
}

#[test]
fn a_store_outside_every_enrolled_folder_is_refused_a_cut() {
    install().expect("install");
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("s.db");
    drop(store(&path));
    assert!(cut(&path).is_err());
    assert_eq!(rows(&path), ["full", "normal"]);
}

/// Multi-fault durability test: injects `EIO` (write failure), `ENOSPC` (`Loss::Full`), and
/// failed `fsync` in one test sequence, verifies every single injected fault fired (sometimes
/// check) and surfaced loudly as the expected SQLite error code, and confirms the database
/// remains intact afterwards.
#[test]
fn multi_fault_eio_enospc_and_failed_fsync_surface_loudly() {
    install().expect("install");
    let probe = tempfile::tempdir().expect("probe dir");
    let _probe_enrolled = enroll(probe.path()).expect("enroll probe");
    let probe_path = probe.path().join("s.db");
    drop(store(&probe_path));
    let before = sw_power_loss::calls(probe.path())
        .expect("calls before")
        .len();
    let conn = open(&probe_path);
    insert(&conn, "FULL", "probe-row");
    let probe_calls = sw_power_loss::calls(probe.path()).expect("calls after");
    drop(conn);
    let write_rel = (before..probe_calls.len())
        .find(|&i| {
            probe_calls[i].file == sw_power_loss::FileKind::Wal
                && probe_calls[i].kind == sw_power_loss::CallKind::Write
        })
        .expect("probe WAL write")
        - before;
    let sync_rel = (before..probe_calls.len())
        .find(|&i| {
            probe_calls[i].file == sw_power_loss::FileKind::Wal
                && probe_calls[i].kind == sw_power_loss::CallKind::Sync
        })
        .expect("probe WAL sync")
        - before;

    // 1. EIO via Loss::Failed on the WAL write.
    let eio_dir = tempfile::tempdir().expect("eio dir");
    let _eio = enroll(eio_dir.path()).expect("enroll eio");
    let eio_path = eio_dir.path().join("s.db");
    drop(store(&eio_path));
    let base = sw_power_loss::calls(eio_dir.path())
        .expect("eio base")
        .len();
    sw_power_loss::arm_loss(
        eio_dir.path(),
        Loss::Failed {
            at: base + write_rel,
            errno: 5,
        },
    )
    .expect("arm eio");
    let conn = open(&eio_path);
    conn.pragma_update(None, "synchronous", "FULL")
        .expect("FULL");
    let err = conn
        .execute("INSERT INTO t (v) VALUES ('eio')", [])
        .expect_err("EIO must surface loudly");
    let sqlite_err = err.sqlite_error().expect("sqlite error on EIO");
    assert_eq!(
        sqlite_err.extended_code,
        rusqlite::ffi::SQLITE_IOERR_WRITE,
        "expected SQLITE_IOERR_WRITE, got {sqlite_err:?}"
    );
    assert_eq!(
        sw_power_loss::injected_errors_fired(eio_dir.path())
            .expect("fired")
            .len(),
        1
    );
    drop(conn);
    assert_eq!(rows(&eio_path), ["full", "normal"]);

    // 2. ENOSPC via Loss::Full on the WAL write.
    let full_dir = tempfile::tempdir().expect("full dir");
    let _full = enroll(full_dir.path()).expect("enroll full");
    let full_path = full_dir.path().join("s.db");
    drop(store(&full_path));
    let base = sw_power_loss::calls(full_dir.path())
        .expect("full base")
        .len();
    sw_power_loss::arm_loss(
        full_dir.path(),
        Loss::Full {
            at: base + write_rel,
        },
    )
    .expect("arm enospc");
    let conn = open(&full_path);
    conn.pragma_update(None, "synchronous", "FULL")
        .expect("FULL");
    let err = conn
        .execute("INSERT INTO t (v) VALUES ('enospc')", [])
        .expect_err("ENOSPC must surface loudly");
    let sqlite_err = err.sqlite_error().expect("sqlite error on ENOSPC");
    assert_eq!(
        sqlite_err.code,
        rusqlite::ErrorCode::DiskFull,
        "expected DiskFull, got {sqlite_err:?}"
    );
    assert_eq!(
        sw_power_loss::injected_errors_fired(full_dir.path())
            .expect("fired")
            .len(),
        1
    );
    drop(conn);
    assert_eq!(rows(&full_path), ["full", "normal"]);

    // 3. Failed fsync via inject_error(FailedFsync) on the WAL sync.
    let fsync_dir = tempfile::tempdir().expect("fsync dir");
    let _fsync = enroll(fsync_dir.path()).expect("enroll fsync");
    let fsync_path = fsync_dir.path().join("s.db");
    drop(store(&fsync_path));
    let base = sw_power_loss::calls(fsync_dir.path())
        .expect("fsync base")
        .len();
    sw_power_loss::inject_error(
        fsync_dir.path(),
        sw_power_loss::InjectedError {
            at: base + sync_rel,
            kind: sw_power_loss::ErrorKind::FailedFsync { errno: 5 },
        },
    )
    .expect("inject failed fsync");
    let conn = open(&fsync_path);
    conn.pragma_update(None, "synchronous", "FULL")
        .expect("FULL");
    let err = conn
        .execute("INSERT INTO t (v) VALUES ('fsync-fail')", [])
        .expect_err("failed fsync must surface loudly");
    let sqlite_err = err.sqlite_error().expect("sqlite error on failed fsync");
    assert_eq!(
        sqlite_err.extended_code,
        rusqlite::ffi::SQLITE_IOERR_FSYNC,
        "expected SQLITE_IOERR_FSYNC, got {sqlite_err:?}"
    );
    assert_eq!(
        sw_power_loss::injected_errors_fired(fsync_dir.path())
            .expect("fired")
            .len(),
        1
    );
    drop(conn);
    assert_eq!(rows(&fsync_path), ["full", "normal"]);
}
