//! The disk headroom on a real store over a simulated volume: the unattended recovery
//! package's "a full disk refuses new effects before the store wedges". A WAL store wedges
//! when its checkpoint cannot copy the WAL's pages into the database file beside the WAL
//! that still holds them, so the proof is that the refusal leaves room for that copy.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sw_store::{ARTIFACTS, Catalogue, Gauge, Headroom, RecordType, Store, StoreError, Volume};

const NOTES: RecordType = RecordType {
    name: "notes",
    ddl: "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(r#"{"type": "object"}"#),
};

const CATALOGUE: Catalogue = Catalogue::new(&[NOTES, ARTIFACTS]);

const MIB: u64 = 1 << 20;

/// A volume of `capacity` bytes that holds only the store's directory: its free space is
/// the capacity less every file there, the database, its WAL and its shared memory.
#[derive(Debug)]
struct Simulated {
    capacity: u64,
}

fn used(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .expect("the directory lists")
        .map(|e| e.expect("an entry").metadata().expect("its metadata").len())
        .sum()
}

fn size(path: PathBuf) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

impl Volume for Simulated {
    fn free(&self, path: &Path) -> std::io::Result<u64> {
        Ok(self.capacity.saturating_sub(used(path)))
    }
}

fn write(store: &mut Store, body: &str) {
    store
        .full(|tx| {
            tx.execute("INSERT INTO notes (body) VALUES (?1)", [body])?;
            Ok(())
        })
        .expect("the note is written");
}

#[test]
fn below_the_floor_new_work_is_refused_with_room_left_to_settle_and_checkpoint() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("swd.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).expect("the store opens");
    assert_eq!(store.headroom(), Headroom::Unwatched);
    let capacity = 12 * MIB;
    let floor = 4 * MIB;
    store.watch(Gauge {
        floor,
        volume: Arc::new(Simulated { capacity }),
    });
    let body = "x".repeat(16 << 10);

    // New work, each admitted first, until the volume falls below its floor.
    let mut written = 0;
    let refused = loop {
        match store.admit() {
            Ok(headroom) => assert!(matches!(headroom, Headroom::Clear { .. }), "{headroom}"),
            Err(refused) => break refused,
        }
        write(&mut store, &body);
        written += 1;
        assert!(written < 10_000, "the floor never refused");
    };
    assert_eq!(refused.reason(), "SW_STORE_HEADROOM");
    let StoreError::Headroom { free, floor: f, .. } = refused else {
        panic!("{refused}");
    };
    assert_eq!(f, floor);
    assert!(free < floor && free > 0, "{free} bytes free at the refusal");
    assert!(!store.headroom().admits());

    // Work already accepted settles: its writes do not ask.
    write(&mut store, "the receipt of work in flight");
    written += 1;

    // The WAL checkpoints into the room the floor kept: its pages are copied into the
    // database beside the WAL that still holds them, so the peak is the database after
    // the copy plus the WAL before it.
    let wal_before = size(dir.path().join("swd.db-wal"));
    // A second writing connection, as SQLite's own checkpoint runs beside the writer.
    let (busy, _, _): (i64, i64, i64) = rusqlite::Connection::open(&path)
        .expect("a connection")
        .query_row("PRAGMA main.wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .expect("the checkpoint runs");
    assert_eq!(busy, 0, "the checkpoint completed");
    let database_after = size(dir.path().join("swd.db"));
    assert!(
        database_after + wal_before <= capacity,
        "the checkpoint's peak, {} MiB, fit the {} MiB volume",
        (database_after + wal_before) >> 20,
        capacity >> 20
    );

    // The store reopens whole.
    drop(store);
    let (store, _) = Store::open(&path, &CATALOGUE).expect("the store reopens");
    let rows: i64 = store
        .reader()
        .expect("a reader")
        .query_row("SELECT count(*) FROM notes", [], |r| r.get(0))
        .expect("the notes are counted");
    assert_eq!(rows, written);

    // Without the floor the same writer runs on past the volume's end, where a real disk
    // fails the write, or the checkpoint after it.
    let unwatched = tempfile::tempdir().expect("a temporary directory");
    let (mut store, _) =
        Store::open(&unwatched.path().join("swd.db"), &CATALOGUE).expect("the store opens");
    let mut n = 0;
    while used(unwatched.path()) <= capacity {
        assert!(
            store.admit().is_ok(),
            "an unwatched store admits everything"
        );
        write(&mut store, &body);
        n += 1;
        assert!(n < 10_000, "the writer never filled the volume");
    }
    eprintln!(
        "the floor refused after {written} notes with {} KiB free; the checkpoint's peak was {} KiB of {} KiB; unwatched, the volume ended after {n}",
        free >> 10,
        (database_after + wal_before) >> 10,
        capacity >> 10
    );
    assert!(
        n > written,
        "the floor refused at {written}, the volume ended at {n}"
    );
}

#[derive(Debug)]
struct Unreadable;

impl Volume for Unreadable {
    fn free(&self, _path: &Path) -> std::io::Result<u64> {
        Err(std::io::Error::other("statvfs failed"))
    }
}

#[test]
fn a_volume_that_cannot_be_read_refuses_nothing_and_says_so() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (mut store, _) =
        Store::open(&dir.path().join("swd.db"), &CATALOGUE).expect("the store opens");
    store.watch(Gauge {
        floor: Gauge::FLOOR,
        volume: Arc::new(Unreadable),
    });
    let headroom = store.admit().expect("admitted");
    assert!(matches!(&headroom, Headroom::Unread { error } if error.contains("statvfs")));
    assert!(headroom.to_string().contains("could not be read"));
}
