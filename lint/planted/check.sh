#!/usr/bin/env bash
# Planted proofs for the Rust bans of the development loop plan, phase 2. A path in
# clippy.toml's disallowed-methods that names no function, or a crate that is not a
# dependency, is silent, so each ban needs a call that makes it fire.
#
# 1. clippy: a scratch crate in a temporary folder, outside the workspace, calls every banned
#    path once. It is linted with the repository's clippy.toml (CLIPPY_CONF_DIR), and the check
#    asserts that each path in that file fires, and that a call under an #[expect] mark does not.
# 2. ast-grep: planted test files, laid out as the workspace lays out test code, are scanned
#    with the rules under lint/ast-grep; the check asserts that each time and timeout form
#    fires in test code and that non-test code, a paused clock and a marked site do not.
#
# Run from anywhere: lint/planted/check.sh. It reuses target/planted for the build cache.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

# --- clippy ---------------------------------------------------------------------------------
crate="$scratch/planted"
mkdir -p "$crate/src"
# The workspace's own versions, so the cached crates serve the build offline.
python3 - "$root/Cargo.toml" > "$crate/Cargo.toml" <<'PY'
import sys, tomllib
deps = tomllib.load(open(sys.argv[1], "rb"))["workspace"]["dependencies"]
def version(name):
    spec = deps[name]
    return spec if isinstance(spec, str) else spec["version"]
print(f'''[package]
name = "planted"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
jiff = "{version("jiff")}"
rusqlite = {{ version = "{version("rusqlite")}", features = ["bundled"] }}
tokio = {{ version = "{version("tokio")}", default-features = false, features = ["rt", "time", "fs", "process"] }}
''')
PY
cp "$root/Cargo.lock" "$crate/Cargo.lock"
cat > "$crate/src/lib.rs" <<'RS'
//! Each function calls one banned path; the check reads which paths clippy reports.
use std::path::Path;
use std::time::Duration;

pub fn time_std_thread_sleep() { std::thread::sleep(Duration::ZERO) }
pub async fn time_tokio_sleep() { tokio::time::sleep(Duration::ZERO).await }
pub async fn time_tokio_sleep_until() { tokio::time::sleep_until(tokio::time::Instant::from_std(std::time::Instant::now())).await }
pub fn time_instant_now_bare() -> std::time::Instant { let cell = std::sync::OnceLock::new(); *cell.get_or_init(std::time::Instant::now) }
pub fn time_tokio_instant_now() -> tokio::time::Instant { tokio::time::Instant::now() }
pub fn time_system_time_now() -> std::time::SystemTime { std::time::SystemTime::now() }
pub fn time_jiff_timestamp_now() -> jiff::Timestamp { jiff::Timestamp::now() }
pub fn time_jiff_zoned_now() -> jiff::Zoned { jiff::Zoned::now() }

pub fn files_std_write(p: &Path) { let _ = std::fs::write(p, b""); }
pub fn files_std_rename(p: &Path) { let _ = std::fs::rename(p, p); }
pub fn files_std_copy(p: &Path) { let _ = std::fs::copy(p, p); }
pub fn files_std_create(p: &Path) { let _ = std::fs::File::create(p); }
pub fn files_std_open_options(p: &Path) { let _ = std::fs::OpenOptions::new().write(true).open(p); }
pub async fn files_tokio_write(p: &Path) { let _ = tokio::fs::write(p, b"").await; }
pub async fn files_tokio_rename(p: &Path) { let _ = tokio::fs::rename(p, p).await; }
pub async fn files_tokio_copy(p: &Path) { let _ = tokio::fs::copy(p, p).await; }
pub async fn files_tokio_create(p: &Path) { let _ = tokio::fs::File::create(p).await; }
pub async fn files_tokio_open_options(p: &Path) { let _ = tokio::fs::OpenOptions::new().write(true).open(p).await; }
pub fn files_sqlite_open(p: &Path) { let _ = rusqlite::Connection::open(p); }
pub fn files_sqlite_open_with_flags(p: &Path) { let _ = rusqlite::Connection::open_with_flags(p, rusqlite::OpenFlags::default()); }

pub fn process_std() { let _ = std::process::Command::new("true"); }
pub fn process_tokio() { let _ = tokio::process::Command::new("true"); }

pub fn spawn_tokio() { drop(tokio::spawn(async {})); }
pub fn spawn_tokio_task_alias() { drop(tokio::task::spawn(async {})); }
pub fn spawn_blocking() { drop(tokio::task::spawn_blocking(|| {})); }
pub fn spawn_handle(h: &tokio::runtime::Handle) { drop(h.spawn(async {})); }
pub fn spawn_std_thread() { drop(std::thread::spawn(|| {})); }
pub fn spawn_std_builder() { drop(std::thread::Builder::new().spawn(|| {})); }

/// A marked site: the mark is fulfilled, so nothing is reported here.
pub fn marked() {
    #[expect(clippy::disallowed_methods, reason = "debt(time): the planted proof's marked site")]
    std::thread::sleep(Duration::ZERO);
}
RS

CLIPPY_CONF_DIR="$root" cargo clippy --quiet --offline --manifest-path "$crate/Cargo.toml" \
	--target-dir "$root/target/planted" --message-format=json \
	2>"$scratch/clippy.err" >"$scratch/clippy.json" || true
python3 - "$root/clippy.toml" "$scratch/clippy.json" "$crate/src/lib.rs" <<'PY'
import json, re, sys, tomllib
banned = [e["path"] for e in tomllib.load(open(sys.argv[1], "rb"))["disallowed-methods"]]
seen, other, lines = set(), [], set()
for row in open(sys.argv[2]):
    try:
        m = json.loads(row)
    except ValueError:
        continue
    if m.get("reason") != "compiler-message":
        continue
    d = m["message"]
    code = (d.get("code") or {}).get("code")
    if code == "clippy::disallowed_methods":
        seen.add(re.search(r"`([^`]+)`", d["message"]).group(1))
        lines.add(d["spans"][0]["line_start"])
    elif code == "unfulfilled_lint_expectations" or (
        d["level"] == "error" and not d["message"].startswith("aborting")
    ):
        other.append(d["rendered"])
if other:
    sys.exit("planted crate failed to build or left a mark unfulfilled:\n" + "\n".join(other[:5]))
missing = [p for p in banned if p not in seen]
if missing:
    sys.exit("clippy.toml paths that did not fire on their planted call: " + ", ".join(missing))
src = open(sys.argv[3]).read().split("\n")
marked = next(i for i, l in enumerate(src, 1) if "planted proof's marked site" in l) + 1
if marked in lines:
    sys.exit("the #[expect] mark did not cover its site")
print(f"clippy: all {len(banned)} banned paths fire on their planted call; the marked site does not")
PY

# --- ast-grep -------------------------------------------------------------------------------
tree="$scratch/sg"
mkdir -p "$tree/rules" "$tree/crate/src/inner" "$tree/crate/tests/nested" "$tree/core/store/src"
cp "$root"/lint/ast-grep/rust-*.yml "$tree/rules/"
printf 'ruleDirs:\n  - rules\n' >"$tree/sgconfig.yml"
# Each line that must fire ends in "// FIRES"; the others must not.
cat >"$tree/crate/src/lib.rs" <<'RS'
fn not_test_code() { std::thread::sleep(d); let _ = std::time::Instant::now(); }
async fn not_test_deadline() { let _ = tokio::time::timeout(d, f).await; }
#[cfg(test)]
mod tests {
    use tokio::time::{sleep, Duration}; // FIRES
    use std::thread::sleep as nap; // FIRES
    fn a() { std::thread::sleep(d); } // FIRES
    fn b() { thread::sleep(d); } // FIRES
    async fn c() { tokio::time::sleep(d).await; } // FIRES
    async fn d() { time::sleep_until(t).await; } // FIRES
    fn e() { let _ = Instant::now(); } // FIRES
    fn f() { let _ = std::time::SystemTime::now(); } // FIRES
    fn g() { let _ = jiff::Timestamp::now(); } // FIRES
    fn h() { let _ = START.get_or_init(Instant::now); } // FIRES
    fn i() { let _ = json!({ "at": jiff::Timestamp::now() }); } // FIRES
    fn j() {
        // ast-grep-ignore: no-real-time-in-tests -- debt(time): the planted marked site
        std::thread::sleep(d);
    }
    fn k() { let _ = clock.now(); sleep_ms(1); }
    async fn l() { let _ = tokio::time::timeout(d, f).await; } // FIRES
    async fn m() { assert!(tokio::time::timeout_at(t, f).await.is_err()); } // FIRES
    async fn n() { let _ = tokio::time::interval(d); } // FIRES
    async fn o() {
        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): the planted bound
        tokio::time::timeout(d, f).await.unwrap();
    }
    #[tokio::test(start_paused = true)]
    async fn p() { let _ = tokio::time::timeout(d, f).await; }
}
#[cfg(all(test, feature = "x"))]
mod gated { fn a() { std::thread::sleep(d); } } // FIRES
#[cfg(not(test))]
mod live { fn a() { std::thread::sleep(d); } }
#[test]
fn bare_test() { std::thread::sleep(d); } // FIRES
RS
cat >"$tree/crate/src/inner/tests.rs" <<'RS'
fn helper() { std::thread::sleep(d); } // FIRES
RS
cat >"$tree/crate/tests/it.rs" <<'RS'
fn helper() { tokio::time::sleep(d); } // FIRES
async fn bounded() { let _ = tokio::time::timeout(d, f).await; } // FIRES
RS
cat >"$tree/crate/tests/nested/mod.rs" <<'RS'
fn helper() { let _ = Instant::now(); } // FIRES
RS
cat >"$tree/core/store/src/faults.rs" <<'RS'
fn unmarked() { std::thread::sleep(d); } // FIRES
fn marked() {
    #[expect(clippy::disallowed_methods, reason = "debt(time): clippy's mark covers it")]
    std::thread::sleep(d);
}
RS
(cd "$tree" && ast-grep scan --json=stream --error=unused-suppression >"$scratch/sg.json" 2>/dev/null || true)
python3 - "$tree" "$scratch/sg.json" <<'PY'
import json, os, sys
tree = sys.argv[1]
want = set()
for folder, _, files in os.walk(tree):
    for f in files:
        if f.endswith(".rs"):
            path = os.path.join(folder, f)
            for n, line in enumerate(open(path), 1):
                if line.rstrip().endswith("// FIRES"):
                    want.add((os.path.relpath(path, tree), n))
got = set()
for row in open(sys.argv[2]):
    m = json.loads(row)
    got.add((m["file"], m["range"]["start"]["line"] + 1))
missed, extra = sorted(want - got), sorted(got - want)
if missed or extra:
    sys.exit(f"ast-grep: missed {missed}; fired where it must not {extra}")
print(f"ast-grep: the time and timeout rules fire on all {len(want)} planted test sites and nowhere else")
PY
