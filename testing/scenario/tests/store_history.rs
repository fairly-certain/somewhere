//! A store's history from the cut (finding F81, durability/store-history.md). Each cut's
//! daemon stores are saved as SQL text under `testdata/stores/<cut>/`, with each daemon's
//! identity, written by `write_store_fixture` over S16's first step: an owner holding a
//! machine and a start pending under it. Every saved cut opens with this build, keeps its
//! identities, Leases, owners and open Operations, and holds the thirteen invariants. A build
//! that adds an optional member keeps the cut's store, and a build without the member then
//! refuses that store and leaves it as it is.
//!
//! Write a cut's fixture with `make rust-store-fixture CUT=<cut>`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use sw_kernel::faults::{Addition, History};
use sw_kernel::{Mode, ResourceKind, ViewRequest};
use sw_scenario::{Scenario, World, WorldError};

/// The daemons S16 sets up, whose stores a cut saves.
const DAEMONS: [&str; 2] = ["dmn_A", "dmn_B"];

/// The machine dmn_A's owner holds once S16's first step ran.
const MACHINE: &str = "apple/sample-a";

fn stores() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/stores")
}

fn s16() -> Scenario {
    Scenario::load(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/proposals/forge/core-platform/fixtures/scenario-s16.yaml"),
    )
    .expect("S16")
}

/// The store at `path` as SQL text: its application ID, every table and index, every row in
/// row order, and the counters of its AUTOINCREMENT tables. The same store dumps alike.
fn dump(path: &Path) -> String {
    let connection =
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).expect("the store");
    let application: i32 = connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .expect("the application ID");
    let mut out = format!("PRAGMA application_id = {application};\n");
    let mut statement = connection
        .prepare(
            "SELECT type, name, sql FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY CASE type WHEN 'table' THEN 0 ELSE 1 END, name",
        )
        .expect("the schema");
    let objects: Vec<(String, String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .expect("the schema")
        .collect::<Result<_, _>>()
        .expect("the schema");
    for (_, _, sql) in &objects {
        out.push_str(sql);
        out.push_str(";\n");
    }
    for (kind, table, _) in objects.iter().filter(|(kind, ..)| kind == "table") {
        debug_assert_eq!(kind, "table");
        let columns: Vec<String> = connection
            .prepare(&format!("PRAGMA table_info(\"{table}\")"))
            .expect("the columns")
            .query_map([], |row| row.get::<_, String>(1))
            .expect("the columns")
            .collect::<Result<_, _>>()
            .expect("the columns");
        let quoted = columns
            .iter()
            .map(|c| format!("quote(\"{c}\")"))
            .collect::<Vec<_>>()
            .join(" || ',' || ");
        let rows: Vec<String> = connection
            .prepare(&format!("SELECT {quoted} FROM \"{table}\" ORDER BY rowid"))
            .expect("the rows")
            .query_map([], |row| row.get(0))
            .expect("the rows")
            .collect::<Result<_, _>>()
            .expect("the rows");
        for row in rows {
            out.push_str(&format!("INSERT INTO \"{table}\" VALUES ({row});\n"));
        }
    }
    let sequences: Vec<(String, i64)> = connection
        .prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name")
        .and_then(|mut s| {
            s.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
        .unwrap_or_default();
    if !sequences.is_empty() {
        out.push_str("DELETE FROM sqlite_sequence;\n");
        for (name, seq) in sequences {
            out.push_str(&format!(
                "INSERT INTO sqlite_sequence VALUES ('{name}', {seq});\n"
            ));
        }
    }
    out
}

/// Writes the store `sql` dumps at `path`.
fn restore(sql: &str, path: &Path) {
    let connection = Connection::open(path).expect("a new store");
    connection
        .execute_batch(&format!("BEGIN;\n{sql}COMMIT;\n"))
        .expect("the fixture restores");
}

/// Every saved cut, by name.
fn cuts() -> Vec<PathBuf> {
    let mut cuts: Vec<PathBuf> = std::fs::read_dir(stores())
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    cuts.sort();
    cuts
}

/// Restores `cut`'s stores and identities into `dir`, and answers S16 set up to open them at
/// the epoch after the one the cut wrote.
fn restored(cut: &Path, dir: &Path) -> Scenario {
    for daemon in DAEMONS {
        let sql = std::fs::read_to_string(cut.join(format!("{daemon}.sql"))).expect("the dump");
        restore(&sql, &dir.join(format!("{daemon}.db")));
        std::fs::copy(
            cut.join(format!("{daemon}.id")),
            dir.join(format!("{daemon}.id")),
        )
        .expect("the identity");
    }
    let mut scenario = s16();
    for daemon in &mut scenario.setup.daemons {
        daemon.epoch = 2;
    }
    scenario
}

/// The identity a cut saved for `daemon`.
fn identity(cut: &Path, daemon: &str) -> String {
    std::fs::read_to_string(cut.join(format!("{daemon}.id")))
        .expect("the identity")
        .trim()
        .to_owned()
}

/// What a world over a saved cut must still show: each daemon's identity, dmn_A's owner
/// holding the machine, the start pending under it, every View the kernel serves read, and
/// the thirteen invariants.
fn keeps(world: &mut World, cut: &Path) {
    for (index, daemon) in DAEMONS.iter().enumerate() {
        assert_eq!(
            world.nodes[index].id.map(|d| d.to_string()),
            Some(identity(cut, daemon)),
            "{daemon} keeps its identity"
        );
    }
    let now = world.now;
    let kernel = world.nodes[0].kernel.as_mut().expect("dmn_A is open");
    let start = kernel
        .operations()
        .find(|r| r.key.as_str() == "start-1")
        .cloned()
        .expect("the start the cut held");
    assert!(!start.settled(), "the start is still in flight");
    let owner = start.owner.expect("the start acts under an owner");
    let held = kernel
        .leases()
        .holder(ResourceKind::Resource, MACHINE)
        .cloned()
        .expect("the machine's Lease");
    assert_eq!((held.holder, held.mode), (owner, Mode::Owner));
    for view in ["machines", "operation", sw_kernel::ledger::VIEW] {
        kernel
            .view(
                ViewRequest {
                    view: view.into(),
                    operation: (view == "operation").then_some(start.id),
                    ..ViewRequest::default()
                },
                now,
            )
            .unwrap_or_else(|e| panic!("the {view} View: {e}"));
    }
    let problems: Vec<String> = world.invariants().iter().map(ToString::to_string).collect();
    assert!(problems.is_empty(), "{problems:?}");
}

/// The files a store open set aside, which must be none.
fn set_aside(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .expect("a directory")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("unreadable"))
        .collect()
}

/// Writes the fixture of the cut `SOMEWHERE_STORE_FIXTURE` names: S16's stores after its first
/// step, as SQL text, with each daemon's identity.
#[test]
#[ignore = "writes a cut's fixture: make rust-store-fixture CUT=<cut>"]
fn write_store_fixture() {
    let cut =
        std::env::var("SOMEWHERE_STORE_FIXTURE").expect("SOMEWHERE_STORE_FIXTURE names the cut");
    let dir = tempfile::tempdir().expect("a directory");
    let scenario = s16();
    {
        let mut world = World::new(&scenario, dir.path()).expect("the world");
        let failed = world.step(&scenario.steps[0]).expect("S16's first step");
        assert!(failed.is_empty(), "{failed:?}");
    }
    let to = stores().join(&cut);
    std::fs::create_dir_all(&to).expect("the cut's folder");
    for daemon in DAEMONS {
        let sql = dump(&dir.path().join(format!("{daemon}.db")));
        std::fs::write(to.join(format!("{daemon}.sql")), sql).expect("the dump");
        std::fs::copy(
            dir.path().join(format!("{daemon}.id")),
            to.join(format!("{daemon}.id")),
        )
        .expect("the identity");
    }
}

/// The fixture is deterministic: the same build writes the same SQL text for the same steps.
#[test]
fn the_same_steps_dump_the_same_store() {
    let scenario = s16();
    let mut dumps = Vec::new();
    for _ in 0..2 {
        let dir = tempfile::tempdir().expect("a directory");
        {
            let mut world = World::new(&scenario, dir.path()).expect("the world");
            world.step(&scenario.steps[0]).expect("S16's first step");
        }
        dumps.push(dump(&dir.path().join("dmn_A.db")));
    }
    assert_eq!(dumps[0], dumps[1]);
}

#[test]
fn every_saved_cut_opens_with_this_build_and_keeps_its_history() {
    let cuts = cuts();
    assert!(
        !cuts.is_empty(),
        "no cut is saved under {}",
        stores().display()
    );
    for cut in &cuts {
        let dir = tempfile::tempdir().expect("a directory");
        let scenario = restored(cut, dir.path());
        let mut world =
            World::new(&scenario, dir.path()).unwrap_or_else(|e| panic!("{}: {e}", cut.display()));
        keeps(&mut world, cut);
        world
            .advance(jiff::SignedDuration::from_secs(30))
            .expect("the world runs on");
        let problems: Vec<String> = world.invariants().iter().map(ToString::to_string).collect();
        assert!(problems.is_empty(), "{}: {problems:?}", cut.display());
        assert!(set_aside(dir.path()).is_empty(), "{}", cut.display());
    }
}

/// The planted proofs (F81): a build that adds an optional member to the intent entry opens
/// each saved cut's store and keeps its identities, Leases, owners and open Operations; a
/// build without that member then refuses the store as a newer one and leaves it as it is.
#[test]
fn an_added_optional_member_keeps_a_cut_and_a_build_without_it_then_refuses_it() {
    let mut additions = sw_kernel::HISTORY.additions.to_vec();
    additions.push(Addition {
        record: "entries",
        path: "/$defs/intent/properties",
        member: "colour",
    });
    let colour = History {
        additions: Box::leak(additions.into_boxed_slice()),
        retired: sw_kernel::HISTORY.retired,
    };
    for cut in cuts() {
        let dir = tempfile::tempdir().expect("a directory");
        let scenario = restored(&cut, dir.path());
        {
            let mut world = World::with_history(&scenario, dir.path(), colour)
                .unwrap_or_else(|e| panic!("{}: {e}", cut.display()));
            keeps(&mut world, &cut);
        }
        let ids: Vec<String> = DAEMONS
            .iter()
            .map(|d| {
                std::fs::read_to_string(dir.path().join(format!("{d}.id"))).expect("the identity")
            })
            .collect();
        let Err(refused) = World::new(&scenario, dir.path()) else {
            panic!("a build without the member refuses the store");
        };
        let WorldError::Kernel { source, .. } = &refused else {
            panic!("not the kernel's refusal: {refused}");
        };
        assert!(
            matches!(
                &**source,
                sw_kernel::KernelError::Store(forge_store_newer) if forge_store_newer.reason() == "SW_STORE_NEWER"
            ),
            "{source}"
        );
        assert!(set_aside(dir.path()).is_empty(), "nothing set aside");
        let after: Vec<String> = DAEMONS
            .iter()
            .map(|d| {
                std::fs::read_to_string(dir.path().join(format!("{d}.id"))).expect("the identity")
            })
            .collect();
        assert_eq!(ids, after, "the identities are untouched");
    }
}
