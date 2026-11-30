//! A daemon's identity through a power loss (durability/checkpoint.md, "The identity through a
//! power loss"). The power-loss VFS holds SQLite's files to what was synced, and the store's
//! durable writes report their syncs to the same model (`sw_store::faults::observe`), so the
//! identity file and the restore's marker are held to what was synced as well. Its own test
//! binary, because the VFS becomes the process's default SQLite VFS once installed.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Once;

use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    DaemonId, Kernel, KernelConfig, KernelError, Opened, Recovery, RegistryBuilder, RngIds,
};
use sw_power_loss::{CallKind, FileKind, Loss};

fn now() -> jiff::Timestamp {
    "2026-11-10T12:00:00Z".parse().expect("time")
}

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("default")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("approvals", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest("{}").expect("fold"),
    }
}

fn open(path: &Path, seed: u64) -> Result<(Kernel, Recovery), KernelError> {
    Kernel::open(
        path,
        RegistryBuilder::new(1).build().expect("registry"),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(seed)),
        now(),
    )
}

fn restore(path: &Path, seed: u64) -> Result<(Kernel, Recovery), KernelError> {
    Kernel::restore(
        path,
        RegistryBuilder::new(1).build().expect("registry"),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(seed)),
        now(),
    )
}

/// The VFS as the default, and the store's durable writes reporting to its model.
fn model() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        sw_power_loss::install().expect("install");
        sw_store::faults::observe(sw_store::faults::Observer {
            file_synced: sw_power_loss::file_synced,
            renamed: sw_power_loss::renamed,
            folder_synced: sw_power_loss::folder_synced,
        });
    });
}

/// The host loses power under the store at `path` while `kernel` runs.
fn power_loss(kernel: Option<Kernel>, path: &Path) {
    sw_power_loss::cut(path).expect("cut");
    drop(kernel);
    sw_power_loss::restore(path, Loss::Unsynced).expect("restore");
}

fn identity_file(path: &Path) -> Option<String> {
    std::fs::read_to_string(path.with_extension("id"))
        .ok()
        .map(|t| t.trim().to_owned())
}

/// The store's files, without its identity, copied into `to`, as a checkpoint's copy
/// arrives on a replacement host.
fn copy(from: &Path, to: &Path) -> PathBuf {
    let store = to.join("swd.db");
    for suffix in ["", "-wal"] {
        let source = PathBuf::from(format!("{}{suffix}", from.display()));
        if source.exists() {
            std::fs::copy(&source, format!("{}{suffix}", store.display())).expect("copy");
        }
    }
    store
}

/// A store whose one epoch ran under a daemon that stopped cleanly, and that daemon.
fn source() -> (tempfile::TempDir, PathBuf, DaemonId) {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("swd.db");
    let (kernel, recovery) = open(&path, 1).expect("open");
    drop(kernel);
    (dir, path, recovery.daemon)
}

#[test]
fn the_identity_survives_a_power_loss_after_the_first_epoch() {
    model();
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = sw_power_loss::enroll(dir.path()).expect("enroll");
    let path = dir.path().join("swd.db");
    let (kernel, first) = open(&path, 1).expect("open");
    assert_eq!(first.opened, Opened::EmptyStore);
    power_loss(Some(kernel), &path);
    let (_kernel, again) = open(&path, 2).expect("reopen");
    assert_eq!(again.opened, Opened::Existing);
    assert_eq!(
        again.daemon, first.daemon,
        "the daemon keeps the identity its store's epoch names"
    );
    assert_eq!(
        identity_file(&path).as_deref(),
        Some(first.daemon.to_string().as_str())
    );
}

/// The identity file is a copy of what the store holds. A file that names another daemon, or
/// none, does not change who the store's daemon is.
#[test]
fn the_store_names_the_identity_and_the_file_follows_it() {
    model();
    let (dir, path, daemon) = source();
    std::fs::write(
        path.with_extension("id"),
        "dmn_01M6FYH37WM416B4G08RYAJBBG\n",
    )
    .expect("write");
    let (kernel, recovery) = open(&path, 2).expect("reopen");
    assert_eq!(recovery.daemon, daemon);
    assert_eq!(
        identity_file(&path).as_deref(),
        Some(daemon.to_string().as_str())
    );
    drop(kernel);
    std::fs::remove_file(path.with_extension("id")).expect("remove");
    let (_kernel, recovery) = open(&path, 3).expect("reopen");
    assert_eq!(recovery.daemon, daemon);
    drop(dir);
}

/// The other half of the restore hole: a power loss after the copy was restored but before
/// its first commit reached the disk. A plain start of the daemon, as the init system makes,
/// must carry on the restore, not open the copy as an established daemon.
#[test]
fn a_restore_cut_before_its_first_commit_resumes_as_a_restore_on_a_plain_start() {
    model();
    let (_source_dir, source, original) = source();
    // A dry run on a copy numbers the restore's store calls.
    let dry = tempfile::tempdir().expect("dir");
    let dry_store = copy(&source, dry.path());
    let enrolled = sw_power_loss::enroll(dry.path()).expect("enroll");
    let (kernel, restored) = restore(&dry_store, 7).expect("restore");
    assert!(restored.transfer.is_some());
    drop(kernel);
    let first_sync = sw_power_loss::calls(dry.path())
        .expect("calls")
        .iter()
        .position(|c| c.file == FileKind::Wal && c.kind == CallKind::Sync)
        .expect("the restore's first commit syncs the WAL");
    drop(enrolled);

    let dir = tempfile::tempdir().expect("dir");
    let store = copy(&source, dir.path());
    let _enrolled = sw_power_loss::enroll(dir.path()).expect("enroll");
    sw_power_loss::arm(dir.path(), first_sync).expect("arm");
    let cut = restore(&store, 7);
    assert!(cut.is_err(), "the restore's first commit fails at the cut");
    power_loss(None, &store);

    let (_kernel, started) = open(&store, 8).expect("a plain start");
    assert_eq!(
        started.opened,
        Opened::Restored { from: original },
        "the plain start carries on the restore"
    );
    assert!(
        started.transfer.is_some(),
        "the copy waits on a person's establishment"
    );
    assert_ne!(started.daemon, original);
}

/// A restore whose first commit reached the disk has no marker left once it opened, and a
/// plain start after it continues the restored daemon, still waiting on its establishment.
#[test]
fn a_restore_that_committed_continues_under_its_new_identity() {
    model();
    let (_source_dir, source, original) = source();
    let dir = tempfile::tempdir().expect("dir");
    let store = copy(&source, dir.path());
    let (kernel, restored) = restore(&store, 7).expect("restore");
    assert!(!store.with_extension("restoring").exists());
    drop(kernel);
    let (_kernel, started) = open(&store, 8).expect("a plain start");
    assert_eq!(started.opened, Opened::Existing);
    assert_eq!(started.daemon, restored.daemon);
    assert_ne!(started.daemon, original);
    assert_eq!(started.transfer, restored.transfer);
}

/// `forged --restore-from` places a snapshot and marks it before anything opens it. If the
/// daemon dies right after, a power loss later included, the next plain start opens the copy
/// as a restore, not as the daemon it came from.
#[test]
fn a_marked_copy_opens_as_a_restore_on_a_plain_start() {
    model();
    let (_source_dir, source, original) = source();
    let dir = tempfile::tempdir().expect("dir");
    let _enrolled = sw_power_loss::enroll(dir.path()).expect("enroll");
    let store = copy(&source, dir.path());
    sw_kernel::mark_restore(&store, original).expect("mark");
    power_loss(None, &store);
    let (_kernel, started) = open(&store, 8).expect("a plain start");
    assert_eq!(started.opened, Opened::Restored { from: original });
    assert!(started.transfer.is_some());
    assert_ne!(started.daemon, original);
}
