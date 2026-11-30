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
