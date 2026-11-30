package worktree

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAtLeast(t *testing.T) {
	for _, c := range []struct {
		have, want string
		ok         bool
	}{
		{"0.19.0", "0.19.0", true}, {"0.19.1", "0.19.0", true}, {"0.20", "0.19.0", true},
		{"1.0.0", "0.19.0", true}, {"0.18.9", "0.19.0", false}, {"0.19", "0.19.1", false},
	} {
		if got := atLeast(c.have, c.want); got != c.ok {
			t.Errorf("atLeast(%s, %s) = %v", c.have, c.want, got)
		}
	}
}

// legacyConfig is the worktrees' Cargo configuration as forge-worktree add wrote it before the
// user-wide setup.
func legacyConfig(dir string) string {
	return `# Written once by forge-worktree add (docs/contributing/README.md, "Agent worktrees").
[build]
rustc-wrapper = "sccache"

[env]
SCCACHE_DIR = "` + dir + `"
SCCACHE_CACHE_SIZE = "20G"
SCCACHE_IGNORE_SERVER_IO_ERROR = "1"
`
}

// sccacheFixture is a repository whose cli/Makefile pins sccache 0.19.0, and an env whose
// sccache version and Cargo home the test sets.
func sccacheFixture(t *testing.T) (*fixture, *string, func() Env) {
	t.Helper()
	f := newFixture(t)
	if err := os.MkdirAll(filepath.Join(f.primary, "cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.primary, "cli", "Makefile"), []byte("GO ?= go\nSCCACHE_VERSION ?= 0.19.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	have := new(string)
	*have = "0.19.0"
	return f, have, func() Env {
		e := f.env(f.primary)
		e.Sccache = func(context.Context) string { return *have }
		e.SccacheStart = func(context.Context, string) error { return nil }
		e.SccacheDir = filepath.Join(f.tmp, "sccache")
		e.CargoHome = filepath.Join(f.tmp, "cargo")
		return e
	}
}

// TestAddWritesNoSccacheConfiguration: add only says what wraps the new worktree's builds: the
// user's Cargo configuration, the worktrees' old one, or nothing. It never writes either.
func TestAddWritesNoSccacheConfiguration(t *testing.T) {
	f, have, env := sccacheFixture(t)
	ctx := context.Background()
	legacy := filepath.Join(f.primary, SccacheConfig)
	user := filepath.Join(f.tmp, "cargo", "config.toml")

	added, err := Add(ctx, env(), AddRequest{Lane: "core", Name: "a"})
	if err != nil || !strings.Contains(added.Sccache, "not set up for this user: make sccache-setup") || exists(legacy) || exists(user) {
		t.Fatalf("not set up: %q, %v", added.Sccache, err)
	}
	if err := os.MkdirAll(filepath.Dir(legacy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte(legacyConfig(filepath.Join(f.tmp, "sccache"))), 0o600); err != nil {
		t.Fatal(err)
	}
	added, err = Add(ctx, env(), AddRequest{Lane: "core", Name: "b"})
	if err != nil || !strings.Contains(added.Sccache, legacy+" makes sccache the rustc wrapper of every agent worktree; make sccache-setup replaces it") {
		t.Fatalf("legacy: %q, %v", added.Sccache, err)
	}
	if err := SetupSccache(ctx, env(), SccacheSetupRequest{CargoHome: env().CargoHome, Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if exists(legacy) || !exists(user) {
		t.Fatalf("the setup kept the redundant %s, or wrote no %s", legacy, user)
	}
	added, err = Add(ctx, env(), AddRequest{Lane: "core", Name: "c"})
	if err != nil || !strings.Contains(added.Sccache, user+" makes sccache 0.19.0 the rustc wrapper of every Cargo build") || exists(legacy) {
		t.Fatalf("user-wide: %q, %v", added.Sccache, err)
	}
	*have = ""
	added, err = Add(ctx, env(), AddRequest{Lane: "core", Name: "d"})
	if err != nil || !strings.Contains(added.Sccache, "WARNING") || !strings.Contains(added.Sccache, "every Cargo build fails") || !strings.Contains(added.Sccache, "sccache-unset") {
		t.Fatalf("user-wide, sccache gone: %q, %v", added.Sccache, err)
	}
	if w, err := SccacheWarning(ctx, env()); err != nil || !strings.Contains(w, user) || !strings.Contains(w, "no sccache is on PATH") {
		t.Fatalf("list warning: %q, %v", w, err)
	}
	// The primary checkout gets no configuration of its own.
	if exists(filepath.Join(f.primary, ".cargo")) {
		t.Fatal("add configured the primary checkout")
	}
}

// TestBrokenSccacheIsWarnedAndRemoved: with the worktrees' old configuration and no usable
// sccache on PATH, list warns, prune --dry-run says it would remove it, and prune removes it.
// With a usable sccache it is kept until the user's configuration makes it redundant; prune
// then removes it too, and removing the last worktree removes it.
func TestBrokenSccacheIsWarnedAndRemoved(t *testing.T) {
	f, have, env := sccacheFixture(t)
	ctx := context.Background()
	legacy := filepath.Join(f.primary, SccacheConfig)
	write := func() {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(legacy), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacy, []byte(legacyConfig(filepath.Join(f.tmp, "sccache"))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Add(ctx, env(), AddRequest{Lane: "core", Name: "a"}); err != nil {
		t.Fatal(err)
	}
	write()
	if w, err := SccacheWarning(ctx, env()); err != nil || w != "" {
		t.Fatalf("a usable sccache was warned about: %q, %v", w, err)
	}
	if result, err := Prune(ctx, env(), PruneOptions{}); err != nil || result.SccacheRemoved != "" || !exists(legacy) {
		t.Fatalf("a usable sccache's configuration was pruned: %+v, %v", result, err)
	}
	*have = ""
	if w, err := SccacheWarning(ctx, env()); err != nil || !strings.Contains(w, "no sccache is on PATH") || !strings.Contains(w, "Cargo fails in every agent worktree") {
		t.Fatalf("list warning: %q, %v", w, err)
	}
	result, err := Prune(ctx, env(), PruneOptions{DryRun: true})
	if err != nil || result.SccacheRemoved != legacy || !exists(legacy) {
		t.Fatalf("dry run: %+v, %v", result, err)
	}
	result, err = Prune(ctx, env(), PruneOptions{})
	if err != nil || result.SccacheRemoved != legacy || exists(legacy) {
		t.Fatalf("prune: %+v, %v", result, err)
	}
	// Redundant: the user's configuration sets sccache.
	*have = "0.19.0"
	write()
	user := filepath.Join(f.tmp, "cargo", "config.toml")
	if err := os.MkdirAll(filepath.Dir(user), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte("[build]\nrustc-wrapper = \"sccache\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err = Prune(ctx, env(), PruneOptions{})
	if err != nil || result.SccacheRemoved != legacy || !strings.Contains(result.SccacheWhy, "redundant") || exists(legacy) {
		t.Fatalf("redundant: %+v, %v", result, err)
	}
	// Removing the last worktree removes it.
	write()
	if err := Remove(ctx, env(), "core-a", true); err != nil {
		t.Fatal(err)
	}
	if exists(legacy) {
		t.Fatal("removing the last worktree kept the old configuration")
	}
}

// writeTarget fills a worktree's target with an incremental folder and a dependency folder of
// kib KiB each, and Cargo's lock file.
func writeTarget(t *testing.T, worktree string, kib int) string {
	t.Helper()
	target := filepath.Join(worktree, "target")
	for _, dir := range []string{"incremental", "deps"} {
		p := filepath.Join(target, "debug", dir)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "data"), make([]byte, kib<<10), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(target, "debug", ".cargo-lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return target
}

func TestPruneTrimsTargetsOverBudget(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var targets []string
	for _, name := range []string{"a", "b", "c"} {
		added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: name})
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, writeTarget(t, added.Path, 512))
	}
	primaryTarget := writeTarget(t, f.primary, 512)
	// A linked worktree outside .claude/worktrees (such as a T3 or cache worktree) is also
	// bounded; only the pre-push hook's own worktree is left untouched.
	outside := filepath.Join(f.tmp, "outside")
	run(t, f.primary, "git", "worktree", "add", "-q", "--detach", outside, "main")
	outsideTarget := writeTarget(t, outside, 512)
	pushTree := filepath.Join(f.push, "tree.abc123")
	run(t, f.primary, "git", "worktree", "add", "-q", "--detach", pushTree, "main")
	f.pushHook = true
	untouched := []string{writeTarget(t, pushTree, 512)}
	// c's lock is held, as by a running Cargo.
	lock, err := os.Open(filepath.Join(targets[2], "debug", ".cargo-lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	// A budget of 768 KiB: each target holds about 1 MiB, and about 512 KiB without its
	// incremental folder. The dry run removes nothing.
	byTarget := func(r PruneResult) map[string]string {
		out := map[string]string{}
		for _, a := range r.Targets {
			out[a.Target] = a.Action
		}
		return out
	}
	result, err := Prune(ctx, f.env(f.primary), PruneOptions{DryRun: true, TargetBudget: 768 << 10})
	if err != nil {
		t.Fatal(err)
	}
	got := byTarget(result)
	if got[targets[0]] != "incremental" || got[targets[1]] != "incremental" || got[targets[2]] != "locked" || got[outsideTarget] != "incremental" || got[primaryTarget] != "" {
		t.Fatalf("dry run: %+v", result.Targets)
	}
	allExist(t, []string{filepath.Join(targets[0], "debug", "incremental"), filepath.Join(targets[1], "debug", "incremental"), filepath.Join(outsideTarget, "debug", "incremental")}, true)

	result, err = Prune(ctx, f.env(f.primary), PruneOptions{TargetBudget: 768 << 10})
	if err != nil {
		t.Fatal(err)
	}
	if got := byTarget(result); got[targets[0]] != "incremental" || got[targets[2]] != "locked" || got[outsideTarget] != "incremental" {
		t.Fatalf("prune: %+v", result.Targets)
	}
	allExist(t, []string{filepath.Join(targets[0], "debug", "incremental"), filepath.Join(outsideTarget, "debug", "incremental")}, false)
	allExist(t, []string{filepath.Join(targets[0], "debug", "deps"), filepath.Join(outsideTarget, "debug", "deps"), filepath.Join(targets[2], "debug", "incremental"), filepath.Join(primaryTarget, "debug", "incremental")}, true)

	// Under a budget of 256 KiB the remaining dependencies are still over: the whole target
	// goes, except the locked one and the primary checkout's.
	result, err = Prune(ctx, f.env(f.primary), PruneOptions{TargetBudget: 256 << 10})
	if err != nil {
		t.Fatal(err)
	}
	if got := byTarget(result); got[targets[0]] != "target" || got[targets[1]] != "target" || got[outsideTarget] != "target" || got[targets[2]] != "locked" {
		t.Fatalf("small budget: %+v", result.Targets)
	}
	allExist(t, []string{targets[0], targets[1], outsideTarget}, false)
	allExist(t, []string{targets[2], primaryTarget}, true)

	// With the lock released the last one is trimmed too.
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	result, err = Prune(ctx, f.env(f.primary), PruneOptions{TargetBudget: 256 << 10})
	if err != nil || len(result.Targets) != 1 || result.Targets[0].Action != "target" {
		t.Fatalf("released: %+v, %v", result.Targets, err)
	}
	allExist(t, []string{targets[2]}, false)
	allExist(t, append([]string{primaryTarget}, untouched...), true)
}

// fill writes a file of kib KiB in each folder, making the folders.
func fill(t *testing.T, kib int, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "data"), make([]byte, kib<<10), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// holdLock takes a target's debug lock, as a running Cargo does, until the test ends or the
// answered function releases it.
func holdLock(t *testing.T, target string) func() {
	t.Helper()
	lock, err := os.OpenFile(filepath.Join(target, "debug", ".cargo-lock"), os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	release := func() { _ = lock.Close() }
	t.Cleanup(release)
	return release
}

// TestPrunePrimaryTargetOverBudget: the primary checkout's target loses debug/incremental when
// that is enough, then target/debug, and never its gates or dist builds; a Cargo's lock keeps it.
func TestPrunePrimaryTargetOverBudget(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	target := writeTarget(t, f.primary, 512)
	others := []string{filepath.Join(target, "gates"), filepath.Join(target, "dist")}
	fill(t, 512, others...)

	release := holdLock(t, target)
	result, err := Prune(ctx, f.env(f.primary), PruneOptions{PrimaryTargetBudget: 1700 << 10})
	if err != nil || result.Primary == nil || result.Primary.Action != "locked" {
		t.Fatalf("locked: %+v, %v", result.Primary, err)
	}
	allExist(t, []string{filepath.Join(target, "debug", "incremental")}, true)
	release()

	result, err = Prune(ctx, f.env(f.primary), PruneOptions{DryRun: true, PrimaryTargetBudget: 1700 << 10})
	if err != nil || result.Primary == nil || result.Primary.Action != "incremental" || result.Primary.Freed < 512<<10 {
		t.Fatalf("dry run: %+v, %v", result.Primary, err)
	}
	allExist(t, []string{filepath.Join(target, "debug", "incremental")}, true)

	result, err = Prune(ctx, f.env(f.primary), PruneOptions{PrimaryTargetBudget: 1700 << 10})
	if err != nil || result.Primary == nil || result.Primary.Action != "incremental" {
		t.Fatalf("incremental: %+v, %v", result.Primary, err)
	}
	allExist(t, []string{filepath.Join(target, "debug", "incremental")}, false)
	allExist(t, append([]string{filepath.Join(target, "debug", "deps")}, others...), true)

	// Without its incremental folder the target is still over 768 KiB: debug goes, and the
	// gates and dist builds stay although the target stays over.
	result, err = Prune(ctx, f.env(f.primary), PruneOptions{PrimaryTargetBudget: 768 << 10})
	if err != nil || result.Primary == nil || result.Primary.Action != "debug" {
		t.Fatalf("debug: %+v, %v", result.Primary, err)
	}
	allExist(t, []string{filepath.Join(target, "debug")}, false)
	allExist(t, others, true)
	if len(result.Targets) != 0 {
		t.Fatalf("the primary target was counted as an agent worktree's: %+v", result.Targets)
	}
}

// TestPruneAgesIncrementalFolders: an incremental crate folder unused for longer than the age
// goes, in the primary checkout and the agent worktrees, for the host and a target triple; a
// newer one, the deps folder, and every folder of a locked target stay; an age of 0 does nothing.
func TestPruneAgesIncrementalFolders(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "a"})
	if err != nil {
		t.Fatal(err)
	}
	locked, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "b"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old := now.Add(-10 * 24 * time.Hour)
	var stale, fresh []string
	for _, worktree := range []string{f.primary, added.Path, locked.Path} {
		target := filepath.Join(worktree, "target")
		gone := []string{
			filepath.Join(target, "debug", "incremental", "forge_core-1abc"),
			filepath.Join(target, "x86_64-unknown-linux-gnu", "debug", "incremental", "forge_core-2def"),
		}
		kept := []string{filepath.Join(target, "debug", "incremental", "forge_cli-3fed"), filepath.Join(target, "debug", "deps")}
		fill(t, 64, append(slices.Clone(gone), kept...)...)
		for _, dir := range append(slices.Clone(gone), kept[1]) {
			if err := os.Chtimes(dir, old, old); err != nil {
				t.Fatal(err)
			}
		}
		if worktree == locked.Path {
			kept = append(kept, gone...)
		} else {
			stale = append(stale, gone...)
		}
		fresh = append(fresh, kept...)
	}
	holdLock(t, filepath.Join(locked.Path, "target"))
	week := 7 * 24 * time.Hour

	if result, err := Prune(ctx, f.env(f.primary), PruneOptions{Now: now}); err != nil || len(result.Aged) != 0 {
		t.Fatalf("days 0: %+v, %v", result.Aged, err)
	}
	result, err := Prune(ctx, f.env(f.primary), PruneOptions{DryRun: true, Now: now, IncrementalAge: week})
	if err != nil || len(result.Aged) != 3 {
		t.Fatalf("dry run: %+v, %v", result.Aged, err)
	}
	allExist(t, stale, true)
	for _, a := range result.Aged {
		if a.Folders != 2 || a.Locked != (a.Target == filepath.Join(locked.Path, "target")) || (!a.Locked && a.Freed < 128<<10) {
			t.Fatalf("dry run: %+v", result.Aged)
		}
	}
	if _, err := Prune(ctx, f.env(f.primary), PruneOptions{Now: now, IncrementalAge: week}); err != nil {
		t.Fatal(err)
	}
	allExist(t, stale, false)
	allExist(t, fresh, true)
}

// TestPruneTotalTargetBudgetLRU: when linked worktree targets are each under TargetBudget but
// together exceed TotalTargetBudget, prune evicts the oldest unlocked targets first and keeps
// the newest ones intact.
func TestPruneTotalTargetBudgetLRU(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	older, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "old"})
	if err != nil {
		t.Fatal(err)
	}
	newer, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "new"})
	if err != nil {
		t.Fatal(err)
	}
	olderTarget := writeTarget(t, older.Path, 512)
	newerTarget := writeTarget(t, newer.Path, 512)
	oldTime := time.Now().Add(-2 * time.Hour)
	_ = filepath.WalkDir(olderTarget, func(p string, _ os.DirEntry, _ error) error {
		_ = os.Chtimes(p, oldTime, oldTime)
		return nil
	})
	// Each target is ~1 MiB (2 MiB total). Per-target budget is 2 MiB (none individually over),
	// total budget is 1200 KiB: olderTarget is evicted and newerTarget stays.
	dry, err := Prune(ctx, f.env(f.primary), PruneOptions{DryRun: true, TargetBudget: 2 << 20, TotalTargetBudget: 1200 << 10})
	if err != nil || len(dry.Targets) != 1 || dry.Targets[0].Target != olderTarget || dry.Targets[0].Action != "target" {
		t.Fatalf("dry run: %+v, %v", dry.Targets, err)
	}
	allExist(t, []string{olderTarget, newerTarget}, true)

	res, err := Prune(ctx, f.env(f.primary), PruneOptions{TargetBudget: 2 << 20, TotalTargetBudget: 1200 << 10})
	if err != nil || len(res.Targets) != 1 || res.Targets[0].Target != olderTarget || res.Targets[0].Action != "target" {
		t.Fatalf("prune: %+v, %v", res.Targets, err)
	}
	allExist(t, []string{olderTarget}, false)
	allExist(t, []string{newerTarget}, true)
}
