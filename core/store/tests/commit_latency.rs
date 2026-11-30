//! F29: what a `Full` commit costs on this host's disk, now that every commit asks for
//! `SQLITE_SYNC_FULL` (F79), which is `F_FULLFSYNC` on the Mac. Ignored by default: it waits
//! between commits and its numbers mean something only on the host being measured.
//!
//! On the Mac, from the repository root:
//!
//! ```text
//! SOMEWHERE_SCORECARD="$PWD/cli/bin/scorecard.jsonl" SOMEWHERE_SCORECARD_RUN=mac \
//!   cargo test -p forge-store --release --locked --test commit_latency -- --ignored --nocapture
//! ```
//!
//! It commits `SOMEWHERE_COMMITS` (250) rows of an Intent's size, `SOMEWHERE_COMMIT_GAP_MS` (150)
//! apart, in a store under `SOMEWHERE_COMMIT_DIR` (by default Cargo's test folder in `target/`,
//! never a tmpfs), times each commit,
//! prints the percentiles and appends `store.full_commit.p95` in milliseconds to the scorecard
//! when `SOMEWHERE_SCORECARD` names a file. Point `SOMEWHERE_COMMIT_DIR` at the folder `swd.db`
//! lives in to measure that volume.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::io::Write as _;
use std::time::{Duration, Instant};

use sw_store::{ARTIFACTS, Catalogue, RecordType, Store};

const INTENTS: RecordType = RecordType {
    name: "intents",
    ddl: "CREATE TABLE intents (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT;",
    body_schema: Some(r#"{"type": "object"}"#),
};

const CATALOGUE: Catalogue = Catalogue::new(&[INTENTS, ARTIFACTS]);

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let rank = (p * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

#[test]
#[ignore = "a measurement for one host's disk, run by hand (F29)"]
fn full_commit_latency() {
    let commits = env("SOMEWHERE_COMMITS", 250);
    let gap = Duration::from_millis(env("SOMEWHERE_COMMIT_GAP_MS", 150));
    // Not the system's temporary folder: on Linux that is often tmpfs, where a sync costs
    // nothing. Cargo's folder for test files sits in target/, on the source tree's disk.
    let folder = std::env::var("SOMEWHERE_COMMIT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    let measured = tempfile::tempdir_in(&folder).expect("a folder on the measured volume");
    let (mut store, _) = Store::open(&measured.path().join("bench.db"), &CATALOGUE).expect("open");
    // About the size of an accepted entry and its Intent.
    let body = format!("{{\"intent\": \"{}\"}}", "x".repeat(900));
    let mut took = Vec::new();
    for _ in 0..commits {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the gap between measured commits
        std::thread::sleep(gap);
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): times a Full commit
        let started = Instant::now();
        store
            .full(|tx| {
                tx.execute("INSERT INTO intents (body) VALUES (?1)", [&body])?;
                Ok(())
            })
            .expect("the commit");
        took.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    took.sort_by(f64::total_cmp);
    let (p50, p95, p99) = (
        percentile(&took, 0.50),
        percentile(&took, 0.95),
        percentile(&took, 0.99),
    );
    let max = took.last().copied().unwrap_or_default();
    eprintln!(
        "store | full commit | {commits} commits {} ms apart in {}: p50 {p50:.3} ms, p95 {p95:.3} ms, p99 {p99:.3} ms, max {max:.3} ms",
        gap.as_millis(),
        folder.display()
    );
    if let Ok(path) = std::env::var("SOMEWHERE_SCORECARD")
        && !path.is_empty()
    {
        let run = std::env::var("SOMEWHERE_SCORECARD_RUN").unwrap_or_else(|_| "rust".into());
        let commit = std::env::var("SOMEWHERE_SCORECARD_COMMIT").unwrap_or_default();
        let line = format!(
            "{{\"metric\":\"store.full_commit.p95\",\"value\":{p95:.3},\"unit\":\"ms\",\"stat\":\"p95\",\"n\":{commits},\"run\":\"{run}\",\"commit\":\"{commit}\",\"at\":\"{}\"}}",
            // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the latency record's wall-clock stamp
            jiff::Timestamp::now()
        );
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .expect("the scorecard file");
        writeln!(file, "{line}").expect("write");
    }
}
