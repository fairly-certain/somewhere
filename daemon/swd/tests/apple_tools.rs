//! The Apple kind's tools through `forged`'s own process runner (rust-r2.md, risk 5): a
//! `container` call that hangs is killed at its deadline together with its process group,
//! and so is one whose caller drops it. The `container` here is a script that starts a
//! child of its own and waits, as a hung call with a helper would. Then the machines View's
//! rows of a configured Apple instance: its reserved base offers neither a wake nor a sleep.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::SignedDuration;
use sw_compute::{
    Clock, Deps, InstanceConfig, InstanceId, InstanceRegistry, InventoryQuery, ProviderKind,
    SystemClock,
};
use sw_family_machines::row::MachineRow;
use sw_provider_apple::Tools;
use swd::process::Runner;

const HUNG: &str = "#!/bin/sh\n\
dir=$(dirname \"$0\")\n\
echo $$ > \"$dir/$1.script.pid\"\n\
sleep 60 &\n\
echo $! > \"$dir/$1.child.pid\"\n\
wait\n";

/// Whether `pid` has ended: gone, or a zombie its parent has not reaped yet.
fn ended(pid: &str) -> bool {
    let out = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", pid])
        .output()
        .expect("ps runs");
    let stat = String::from_utf8_lossy(&out.stdout);
    stat.trim().is_empty() || stat.trim_start().starts_with('Z')
}

/// Waits up to five seconds for `pid` to end.
fn ends(pid: &str) -> bool {
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): ends' 5 s deadline
    let until = Instant::now() + Duration::from_secs(5);
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): ends checks its deadline
    while Instant::now() < until {
        if ended(pid) {
            return true;
        }
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): ends polls every 50 ms
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

// The runner has already signalled the group when this is called. Both PID files
// must have been written before that signal, while the fixture could still run.
fn pid(dir: &Path, name: &str) -> String {
    let path = dir.join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let pid = text.trim();
    assert!(!pid.is_empty(), "{} has no PID", path.display());
    pid.to_owned()
}

#[test]
fn a_hung_container_call_is_killed_with_its_group_at_its_deadline_or_when_dropped() {
    let dir = tempfile::tempdir().expect("a directory");
    let container = dir.path().join("container");
    std::fs::write(&container, HUNG).expect("the fake container");
    std::fs::set_permissions(&container, std::fs::Permissions::from_mode(0o755))
        .expect("executable");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let tools = Tools::new(Arc::new(Runner), clock.clone(), container);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");

    // `machine` is the script's first argument, so each call names its own files.
    let deadline = clock.now().checked_add(SignedDuration::from_secs(1)).ok();
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): times the kill of the hung container call
    let began = Instant::now();
    let answer = runtime.block_on(tools.list(deadline));
    let took = began.elapsed();
    assert!(matches!(&answer, Err(e) if e.ambiguous()), "{answer:?}");
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(5),
        "the call ended {took:?} after it began, not at its one-second deadline"
    );
    let (script, child) = (
        pid(dir.path(), "machine.script.pid"),
        pid(dir.path(), "machine.child.pid"),
    );
    assert!(
        ends(&script),
        "the hung container {script} outlived its deadline"
    );
    assert!(ends(&child), "its child {child} outlived the group's kill");
    eprintln!(
        "deadline: the call ended after {took:?}; {script} and its child {child} were killed"
    );

    for name in ["machine.script.pid", "machine.child.pid"] {
        std::fs::remove_file(dir.path().join(name)).expect("removed");
    }
    let dropped = runtime.block_on(async {
        // ast-grep-ignore: no-real-timeout-in-test-files -- debt(timeout): the call must still be waiting when the 500 ms run out
        tokio::time::timeout(Duration::from_millis(500), tools.list(None)).await
    });
    assert!(dropped.is_err(), "the call was still waiting when dropped");
    let (script, child) = (
        pid(dir.path(), "machine.script.pid"),
        pid(dir.path(), "machine.child.pid"),
    );
    assert!(ends(&script), "the dropped container {script} kept running");
    assert!(
        ends(&child),
        "its child {child} kept running after the call was dropped"
    );
}

/// A `container` whose listing is the one recorded on the Mac on 7 November 2026: the
/// base and two ticket machines, all stopped.
const LISTING: &str = "#!/bin/sh\n\
cat \"$(dirname \"$0\")/listing.json\"\n";

#[test]
fn the_apple_base_row_offers_no_wake_and_a_ticket_row_does() {
    let dir = tempfile::tempdir().expect("a directory");
    let recorded = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../providers/compute/apple/testdata/tools/machine-ls.json");
    let recorded: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(recorded).expect("the recording"))
            .expect("JSON");
    std::fs::write(
        dir.path().join("listing.json"),
        recorded["stdout"].as_str().expect("a recorded output"),
    )
    .expect("the listing");
    let container = dir.path().join("container");
    std::fs::write(&container, LISTING).expect("the fake container");
    std::fs::set_permissions(&container, std::fs::Permissions::from_mode(0o755))
        .expect("executable");

    let mut registry = InstanceRegistry::new();
    registry
        .register(sw_provider_apple::factory().expect("the factory"))
        .expect("registered");
    let id = InstanceId::new("local").expect("an ID");
    let deps = Deps {
        clock: Arc::new(SystemClock),
        process: Some(Arc::new(Runner)),
        http: None,
        secrets: None,
    };
    // The configuration names the published base as reserved, so the kind offers no wake or sleep for it.
    let instance = registry
        .configure(
            &InstanceConfig {
                id: id.clone(),
                kind: ProviderKind::new("apple").expect("a kind"),
                configuration: serde_json::json!({
                    "container": container,
                    "reserved": ["base"],
                }),
            },
            &deps,
        )
        .expect("configured")
        .clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let page = runtime
        .block_on(
            instance
                .inventory
                .as_ref()
                .expect("an inventory")
                .observe(InventoryQuery::default()),
        )
        .expect("a page");
    let rows: Vec<(String, bool, bool)> = page
        .resources
        .iter()
        .map(|r| MachineRow::of("mac", "apple", &id, r))
        .map(|row| (row.machine, row.can_wake, row.can_sleep))
        .collect();
    assert_eq!(
        rows,
        [
            ("apple/base".to_owned(), false, false),
            ("apple/int-0003-mac".to_owned(), true, false),
            ("apple/int-0004".to_owned(), true, false),
        ]
    );
}
