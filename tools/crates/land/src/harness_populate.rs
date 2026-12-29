//! Post-land harness cache population and `lands.jsonl` recording.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use sw_tools_core::atomic::ensure_dir;
use sw_tools_core::time::{monotonic_elapsed, now_utc};

use crate::LandError;
use crate::git::git;
use crate::harness::HarnessCache;
use crate::harness_build::{
    HARNESS_BUILT, HARNESS_CACHED, HARNESS_FAILED, HARNESS_TESTS_RAN, HarnessBuilder,
    HarnessOutcome,
};
use crate::harness_key::{harness_key_with_snapshot, sha256_hex};
use crate::harness_snapshot::load_host_snapshot;
use crate::queue::HarnessFn;
use crate::state::{LANDS_FILE, Record, ResultKind, State};

/// Builds and caches the harness for `commit` in the cache's dedicated worktree.
pub fn populate_harness(
    dir: &Path,
    commit: &str,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<HarnessOutcome, LandError> {
    let cache = HarnessCache::default_location()?;
    populate_in_cache(&cache, dir, commit, out, cancel)
}

pub(crate) fn populate_in_cache(
    cache: &HarnessCache,
    dir: &Path,
    commit: &str,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<HarnessOutcome, LandError> {
    let began = monotonic_elapsed();
    let mut outcome = HarnessOutcome {
        result: HARNESS_FAILED.to_owned(),
        ..HarnessOutcome::default()
    };
    let finish = |o: &mut HarnessOutcome| {
        o.ms = i64::try_from(monotonic_elapsed().saturating_sub(began).as_millis())
            .unwrap_or(i64::MAX);
    };

    let (_checkout_lock, _) = crate::lock::take_lock(&cache.lock_path("checkout"), cancel, || {
        let _ = writeln!(
            out,
            "harness: waiting for the harness build that is using the cache's checkout"
        );
    })?;
    outcome.wait_ms =
        i64::try_from(monotonic_elapsed().saturating_sub(began).as_millis()).unwrap_or(i64::MAX);

    let rev_spec = format!("{commit}^{{commit}}");
    let resolved_commit = git(dir, &["rev-parse", "--verify", &rev_spec])?;
    let src = checkout_cache_worktree(cache, dir, &resolved_commit)?;
    let snap = load_host_snapshot(&src)?;
    let (keys, closure) = harness_key_with_snapshot(&src, &resolved_commit, &snap)?;
    let key = keys.binary.clone();
    outcome.key = key.hex.clone();
    outcome.tests = keys.tests.hex.clone();
    let target = cache.root.join("target");
    let builder = HarnessBuilder {
        root: src.clone(),
        target: target.clone(),
        target_arg: Some(target),
        key: key.clone(),
        tree: keys.tree.clone(),
        closure,
        from: format!("commit {resolved_commit}"),
        cancel,
    };
    let short_commit = &resolved_commit[..resolved_commit.len().min(12)];
    outcome.result = HARNESS_CACHED.to_owned();
    if let Some(found) = cache.lookup(&key.hex) {
        let _ = writeln!(
            out,
            "harness: key {} of {short_commit} is in the cache, at {}: no binary to build",
            key.short(),
            found.display()
        );
    } else {
        let _ = writeln!(
            out,
            "harness: building key {} of {short_commit} in {}, forged with the {} profile",
            key.short(),
            src.display(),
            key.profile
        );
        let build_began = monotonic_elapsed();
        let res = cache.ensure(
            &key,
            out,
            cancel,
            |w| {
                let _ = writeln!(
                    w,
                    "harness: waiting for another build of key {}",
                    key.short()
                );
            },
            |into, w| {
                builder.compile(w)?;
                let files = builder.store(into)?;
                Ok((builder.from.clone(), files))
            },
        );
        outcome.build_ms =
            i64::try_from(monotonic_elapsed().saturating_sub(build_began).as_millis())
                .unwrap_or(i64::MAX);
        match res {
            Ok((found, built)) => {
                if built {
                    outcome.result = HARNESS_BUILT.to_owned();
                }
                let _ = writeln!(
                    out,
                    "harness: key {} of {short_commit}: {}, in {}",
                    key.short(),
                    outcome.result,
                    found.display()
                );
            }
            Err(e) => {
                outcome.result = HARNESS_FAILED.to_owned();
                finish(&mut outcome);
                return Err(e);
            }
        }
    }

    let Some((_found, _lock)) = cache.use_key(&key.hex, out, cancel)? else {
        finish(&mut outcome);
        return Err(LandError::Message(format!(
            "key {} was stored but fails its check",
            key.short()
        )));
    };
    outcome.tests_result = HARNESS_CACHED.to_owned();
    if cache.passed(&keys) {
        let _ = writeln!(
            out,
            "harness: tests key {} of {short_commit} passed with these binaries: nothing to run",
            keys.tests.short()
        );
        finish(&mut outcome);
        return Ok(outcome);
    }
    let _ = writeln!(
        out,
        "harness: running forged's harness tests, tests key {} of {short_commit}",
        keys.tests.short()
    );
    let tests_began = monotonic_elapsed();
    let test_res = builder.run_tests(out);
    outcome.tests_ms = i64::try_from(monotonic_elapsed().saturating_sub(tests_began).as_millis())
        .unwrap_or(i64::MAX);
    if let Err(e) = test_res {
        outcome.tests_result = HARNESS_FAILED.to_owned();
        finish(&mut outcome);
        return Err(e);
    }
    outcome.tests_result = HARNESS_TESTS_RAN.to_owned();
    cache.record_pass(&keys, &builder.from, out)?;
    finish(&mut outcome);
    Ok(outcome)
}

fn checkout_cache_worktree(
    cache: &HarnessCache,
    dir: &Path,
    commit: &str,
) -> Result<PathBuf, LandError> {
    let common = git(
        dir,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let sum = sha256_hex(Path::new(&common).to_string_lossy().as_bytes());
    let mut src = cache.root.join(format!("src-{}", &sum[..16]));
    let legacy = cache.root.join("src");
    if !src.join(".git").exists()
        && legacy.join(".git").exists()
        && let Ok(theirs) = git(
            &legacy,
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )
        && Path::new(&theirs) == Path::new(&common)
    {
        src = legacy;
    }
    if !src.join(".git").exists() {
        ensure_dir(&cache.root, 0o755)?;
        git(
            dir,
            &[
                "worktree",
                "add",
                "-q",
                "--force",
                "--detach",
                &src.to_string_lossy(),
                commit,
            ],
        )?;
        return Ok(src);
    }
    git(&src, &["checkout", "-q", "--detach", "--force", commit])?;
    git(&src, &["clean", "-q", "-d", "--force"])?;
    Ok(src)
}

/// Runs the post-land harness build and appends a `harness` record line to `lands.jsonl`.
pub(crate) fn harness_after_land(
    q_dir: &Path,
    s: &State,
    landed: &Record,
    harness: HarnessFn<'_>,
    out: &mut dyn Write,
    cancel: Option<&Arc<AtomicBool>>,
) {
    let began = monotonic_elapsed();
    let (mut outcome, err) = match harness(q_dir, &landed.head, out, cancel) {
        Ok(o) => (o, None),
        Err(e) => (
            HarnessOutcome {
                result: HARNESS_FAILED.to_owned(),
                ..HarnessOutcome::default()
            },
            Some(e),
        ),
    };
    if outcome.result.is_empty() || err.is_some() {
        outcome.result = HARNESS_FAILED.to_owned();
    }
    if outcome.ms == 0 {
        outcome.ms = i64::try_from(monotonic_elapsed().saturating_sub(began).as_millis())
            .unwrap_or(i64::MAX);
    }
    let mut rec = Record::new(now_utc(), landed.branch.clone(), None);
    rec.lane = landed.lane.clone();
    rec.worktree = landed.worktree.clone();
    rec.base = landed.base.clone();
    rec.head = landed.head.clone();
    rec.result = ResultKind::Harness;
    rec.duration_ms = outcome.ms;
    if let Some(ref e) = err {
        rec.detail = format!("the harness build after the land failed: {e}");
        let _ = writeln!(out, "land: {}", rec.detail);
    } else {
        let short_key = &outcome.key[..outcome.key.len().min(12)];
        let short_tests = &outcome.tests[..outcome.tests.len().min(12)];
        let _ = writeln!(
            out,
            "land: harness {}: key {short_key}, tests {}: tests key {short_tests}, in {}ms (waited {}ms, build {}ms, tests {}ms)",
            outcome.result,
            outcome.tests_result,
            outcome.ms,
            outcome.wait_ms,
            outcome.build_ms,
            outcome.tests_ms
        );
    }
    rec.harness = Some(outcome);
    if let Err(aerr) = s.append_json(LANDS_FILE, &rec) {
        let _ = writeln!(out, "land: record the harness build: {aerr}");
    }
}
