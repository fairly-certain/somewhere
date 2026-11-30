package worktree

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHookKeyMatchesCksum(t *testing.T) {
	for in, want := range map[string]string{
		// printf '%s\n' PATH | cksum, recorded on Linux.
		"/home/dev/Development/somewhere/.git":                                   "1337184556",
		"/home/dev/Development/somewhere/.git/worktrees/agent-a29251a446d961e64": "1054092295",
		"a": "2418082923",
	} {
		if got := HookKey(in); got != want {
			t.Errorf("HookKey(%q) = %s, want %s", in, got, want)
		}
	}
	if got := cksum(nil); got != 4294967295 {
		t.Errorf("cksum of nothing = %d", got)
	}
	if _, err := exec.LookPath("cksum"); err != nil {
		return
	}
	in := strings.Repeat("/a/long/path/that/needs/two/length/bytes", 9)
	cmd := exec.Command("cksum")
	cmd.Stdin = strings.NewReader(in + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Fields(string(out))[0]; HookKey(in) != want {
		t.Errorf("HookKey of a %d-byte path = %s, cksum says %s", len(in)+1, HookKey(in), want)
	}
}

// fixture is a primary checkout whose local main is one commit ahead of origin/main, with
// empty hook cache roots and plenty of free disk.
type fixture struct {
	tmp, primary, cache, push string
	free                      uint64
	pushHook                  bool
	out                       bytes.Buffer
}

func (f *fixture) env(dir string) Env {
	return Env{
		Dir: dir, CacheRoot: f.cache, PushRoot: f.push, Out: &f.out,
		FreeBytes:       func(string) (uint64, error) { return f.free, nil },
		PushHookRunning: func(context.Context) bool { return f.pushHook },
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(tmp, "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, v := range localEnvVars {
		t.Setenv(v, "")
		_ = os.Unsetenv(v)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", empty)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@example.com")
	f := &fixture{
		tmp: tmp, primary: filepath.Join(tmp, "repo"), free: 500 * GiB,
		cache: filepath.Join(tmp, "cache", "somewhere", "pre-commit"),
		push:  filepath.Join(tmp, "cache", "somewhere", "pre-push"),
	}
	origin := filepath.Join(tmp, "origin.git")
	run(t, tmp, "git", "init", "--bare", "-b", "main", origin)
	run(t, tmp, "git", "clone", "-q", origin, f.primary)
	run(t, f.primary, "git", "checkout", "-q", "-b", "main")
	// The repository ignores .claude/, as somewhere does.
	if err := os.WriteFile(filepath.Join(f.primary, ".git", "info", "exclude"), []byte(".claude/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commit(t, f.primary, "one")
	run(t, f.primary, "git", "push", "-q", "origin", "main")
	commit(t, f.primary, "two")
	for _, dir := range []string{f.cache, f.push} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func run(t *testing.T, dir string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func commit(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, dir, "git", "add", name)
	run(t, dir, "git", "commit", "-q", "-m", name)
	return run(t, dir, "git", "rev-parse", "HEAD")
}

// cacheEntries writes the entries the hook keeps for a git dir: the snapshot, the Cargo
// target and, unless legacy, the owner file.
func (f *fixture) cacheEntries(t *testing.T, gitDir string, legacy bool) []string {
	t.Helper()
	key := HookKey(gitDir)
	var paths []string
	for _, name := range []string{key, key + "-cargo-target"} {
		p := filepath.Join(f.cache, name, "cli")
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "file"), []byte("cached"), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, filepath.Dir(p))
	}
	if !legacy {
		owner := filepath.Join(f.cache, key+".owner")
		if err := os.WriteFile(owner, []byte(gitDir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, owner)
	}
	return paths
}

func gitDirOf(t *testing.T, dir string) string {
	t.Helper()
	return run(t, dir, "git", "rev-parse", "--absolute-git-dir")
}

func allExist(t *testing.T, paths []string, want bool) {
	t.Helper()
	for _, p := range paths {
		if exists(p) != want {
			t.Errorf("%s exists: %v, want %v", p, exists(p), want)
		}
	}
}

func ptr(n uint64) *uint64 { return &n }

func TestAddStartsFromLocalMainAndRecordsTheLane(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	local := run(t, f.primary, "git", "rev-parse", "main")
	if local == run(t, f.primary, "git", "rev-parse", "origin/main") {
		t.Fatal("the fixture's main is not ahead of origin/main")
	}
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k5"})
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(f.primary, ".claude", "worktrees", "core-k5")
	if added.Path != want || added.Branch != "lane/core/k5" || added.Commit != local || added.Adopted {
		t.Fatalf("added %+v, want %s on lane/core/k5 at %s", added, want, local)
	}
	if head := run(t, want, "git", "rev-parse", "HEAD"); head != local {
		t.Fatalf("the worktree starts at %s, want the local main %s", head, local)
	}
	gitDir := gitDirOf(t, want)
	lane, err := os.ReadFile(filepath.Join(gitDir, LaneFile))
	if err != nil || string(lane) != "core\n" || exists(filepath.Join(gitDir, AdoptedFile)) {
		t.Fatalf("lane file %q, %v", lane, err)
	}

	// Run from the new worktree, add finds the same primary checkout.
	second, err := Add(ctx, f.env(want), AddRequest{Lane: "checks", Name: "two"})
	if err != nil || second.Path != filepath.Join(f.primary, ".claude", "worktrees", "checks-two") {
		t.Fatalf("add from a worktree: %+v, %v", second, err)
	}

	run(t, f.primary, "git", "branch", "topic", "main~1")
	adopted, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "families", Name: "topic", Adopt: "topic"})
	if err != nil || adopted.Branch != "topic" || !adopted.Adopted || run(t, adopted.Path, "git", "branch", "--show-current") != "topic" {
		t.Fatalf("adopt: %+v, %v", adopted, err)
	}
	if !exists(filepath.Join(gitDirOf(t, adopted.Path), AdoptedFile)) {
		t.Fatal("the adopted mark was not written")
	}
}

func TestAddRefusals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, req := range []AddRequest{
		{Lane: "kernel", Name: "k5"},
		{Lane: "", Name: "k5"},
		{Lane: "core", Name: "K5"},
		{Lane: "core", Name: "-k5"},
		{Lane: "core", Name: "../k5"},
		{Lane: "core", Name: strings.Repeat("a", 32)},
	} {
		if _, err := Add(ctx, f.env(f.primary), req); err == nil {
			t.Errorf("add %+v succeeded", req)
		}
	}
	// 189 GiB free less 40 for the target is 149, under the floor of 150.
	f.free = 189 * GiB
	_, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k5"})
	if err == nil || !strings.Contains(err.Error(), "under the floor of 150 GiB") {
		t.Fatalf("add with 189 GiB free: %v", err)
	}
	if exists(filepath.Join(f.primary, ".claude", "worktrees", "core-k5")) {
		t.Fatal("a refused add made the worktree")
	}
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k5", MinFreeGiB: ptr(100)}); err != nil {
		t.Fatalf("add with a floor of 100: %v", err)
	}
	f.free = 190 * GiB
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k6"}); err != nil {
		t.Fatalf("add at exactly the floor: %v", err)
	}
	// The reserve is an option too: 25 GiB free passes a floor of 1 only with a smaller reserve.
	f.free = 25 * GiB
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k7", MinFreeGiB: ptr(1)}); err == nil {
		t.Fatal("add with 25 GiB free and the default reserve of 40 succeeded")
	}
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k7", MinFreeGiB: ptr(1), ReserveGiB: ptr(10)}); err != nil {
		t.Fatalf("add with a reserve of 10: %v", err)
	}
}

func TestAddRemoteZeroReserve(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// 150 GiB free fails a local worktree (needs 150 + 40 = 190 GiB) but passes a remote one
	// whose default local target reserve is 0 GiB.
	f.free = 150 * GiB
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "r1"}); err == nil {
		t.Fatal("local add with 150 GiB free succeeded; expected 40 GiB reserve refusal")
	}
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "r1", Remote: true})
	if err != nil {
		t.Fatalf("remote add with 150 GiB free: %v", err)
	}
	if !added.Remote {
		t.Fatalf("added.Remote = false, want true")
	}

	// MinFreeGiB floor is still enforced for remote worktrees.
	f.free = 149 * GiB
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "r2", Remote: true}); err == nil || !strings.Contains(err.Error(), "under the floor of 150 GiB") {
		t.Fatalf("remote add with 149 GiB free: %v", err)
	}

	// An explicit ReserveGiB is still honored even when Remote is true.
	f.free = 159 * GiB
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "r3", Remote: true, ReserveGiB: ptr(10)}); err == nil || !strings.Contains(err.Error(), "after 10 GiB") {
		t.Fatalf("remote add with explicit reserve 10 and 159 GiB free: %v", err)
	}
	f.free = 160 * GiB
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "r3", Remote: true, ReserveGiB: ptr(10)}); err != nil {
		t.Fatalf("remote add with explicit reserve 10 and 160 GiB free: %v", err)
	}
}

func TestRemoveDirtyUnmergedAndCaches(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	env := f.env(f.primary)
	keep, err := Add(ctx, env, AddRequest{Lane: "core", Name: "keep"})
	if err != nil {
		t.Fatal(err)
	}
	kept := append(f.cacheEntries(t, gitDirOf(t, f.primary), false), f.cacheEntries(t, gitDirOf(t, keep.Path), false)...)

	dirty, err := Add(ctx, env, AddRequest{Lane: "core", Name: "dirty"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirty.Path, "scratch"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Remove(ctx, env, "core-dirty", false); err == nil || !strings.Contains(err.Error(), "uncommitted") {
		t.Fatalf("remove of a dirty tree: %v", err)
	}
	if !exists(dirty.Path) {
		t.Fatal("a refused remove removed the tree")
	}
	if err := Remove(ctx, env, "core-dirty", true); err != nil || exists(dirty.Path) {
		t.Fatalf("forced remove of a dirty tree: %v", err)
	}

	unmerged, err := Add(ctx, env, AddRequest{Lane: "core", Name: "unmerged"})
	if err != nil {
		t.Fatal(err)
	}
	tip := commit(t, unmerged.Path, "work")
	gone := f.cacheEntries(t, gitDirOf(t, unmerged.Path), false)
	if err := Remove(ctx, env, "core-unmerged", false); err == nil || !strings.Contains(err.Error(), "not in the local main") {
		t.Fatalf("remove of an unmerged branch: %v", err)
	}
	f.out.Reset()
	if err := Remove(ctx, env, "core-unmerged", true); err != nil || exists(unmerged.Path) {
		t.Fatalf("forced remove of an unmerged branch: %v", err)
	}
	// The tip is said before anything is deleted.
	said := f.out.String()
	if i, j := strings.Index(said, "deleting worktree "+unmerged.Path+" at tip "+tip), strings.Index(said, "deleted worktree"); i < 0 || j < i ||
		!strings.Contains(said, "deleting branch lane/core/unmerged at tip "+tip) {
		t.Fatalf("forced remove said:\n%s", said)
	}
	if out := run(t, f.primary, "git", "branch", "--list", "lane/core/unmerged"); out != "" {
		t.Fatalf("the branch survived: %s", out)
	}
	allExist(t, gone, false)
	allExist(t, kept, true)

	merged, err := Add(ctx, env, AddRequest{Lane: "core", Name: "merged"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Remove(ctx, f.env(keep.Path), "core-merged", false); err != nil || exists(merged.Path) {
		t.Fatalf("remove of a clean merged tree: %v", err)
	}

	for _, name := range []string{"..", "../..", "core-none", "/tmp", ""} {
		if err := Remove(ctx, env, name, true); err == nil {
			t.Errorf("remove %q succeeded", name)
		}
	}
	if !exists(filepath.Join(f.primary, ".git")) || !exists(keep.Path) {
		t.Fatal("a refused remove touched the primary or a live worktree")
	}
}

// A link under .claude/worktrees must not lead remove to a worktree elsewhere.
func TestRemoveRefusesALink(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	outside := filepath.Join(f.tmp, "outside")
	run(t, f.primary, "git", "worktree", "add", "-q", "-b", "outside", outside, "main")
	root := filepath.Join(f.primary, ".claude", "worktrees")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "evil")); err != nil {
		t.Fatal(err)
	}
	if err := Remove(ctx, f.env(f.primary), "evil", true); err == nil {
		t.Fatal("remove followed a link")
	}
	if !exists(outside) || run(t, f.primary, "git", "branch", "--list", "outside") == "" {
		t.Fatal("the outside worktree or its branch was removed")
	}

	// A linked worktrees folder is refused too.
	if err := os.RemoveAll(filepath.Join(f.primary, ".claude")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.primary, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), root); err != nil {
		t.Fatal(err)
	}
	if err := Remove(ctx, f.env(f.primary), "outside", true); err == nil || !exists(outside) {
		t.Fatalf("remove through a linked worktrees folder: %v", err)
	}
}

// A detached worktree's commits are on no branch: remove must check its HEAD against main.
func TestRemoveRefusesADetachedTipOutsideMain(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	path := filepath.Join(f.primary, ".claude", "worktrees", "detached")
	run(t, f.primary, "git", "worktree", "add", "-q", "--detach", path, "main")
	commit(t, path, "lost")
	if err := Remove(ctx, f.env(f.primary), "detached", false); err == nil || !strings.Contains(err.Error(), "not in the local main") {
		t.Fatalf("remove of a detached tip outside main: %v", err)
	}
	if !exists(path) {
		t.Fatal("the detached worktree was removed")
	}
	run(t, path, "git", "checkout", "-q", "--detach", "main")
	if err := Remove(ctx, f.env(f.primary), "detached", false); err != nil || exists(path) {
		t.Fatalf("remove of a detached tip in main: %v", err)
	}
}

// Merged is judged against the local main, not the primary checkout's HEAD.
func TestRemoveJudgesAgainstMainNotPrimaryHead(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k5"})
	if err != nil {
		t.Fatal(err)
	}
	commit(t, added.Path, "work")
	// The primary checks out another branch that holds the work; main does not.
	run(t, f.primary, "git", "checkout", "-q", "-b", "elsewhere")
	run(t, f.primary, "git", "merge", "-q", "--ff-only", "lane/core/k5")
	if err := Remove(ctx, f.env(f.primary), "core-k5", false); err == nil || !strings.Contains(err.Error(), "not in the local main") {
		t.Fatalf("remove of a branch only the primary's HEAD holds: %v", err)
	}
	if !exists(added.Path) || run(t, f.primary, "git", "branch", "--list", "lane/core/k5") == "" {
		t.Fatal("a refused remove deleted something")
	}
}

// A branch main holds is deleted even when the primary checkout's HEAD does not hold it, which
// is where git branch -d would refuse after the worktree was already gone.
func TestRemoveDeletesABranchMainHoldsWhateverThePrimaryHeadIs(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k5"})
	if err != nil {
		t.Fatal(err)
	}
	commit(t, added.Path, "work")
	run(t, f.primary, "git", "merge", "-q", "--ff-only", "lane/core/k5")
	run(t, f.primary, "git", "checkout", "-q", "-b", "older", "main~2")
	if err := Remove(ctx, f.env(f.primary), "core-k5", false); err != nil {
		t.Fatal(err)
	}
	if exists(added.Path) || run(t, f.primary, "git", "branch", "--list", "lane/core/k5") != "" {
		t.Fatal("the worktree or its branch survived")
	}
}

// A branch checked out in a second worktree fails before anything is deleted.
func TestRemoveFailsEarlyWhenTheBranchIsCheckedOutElsewhere(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k5"})
	if err != nil {
		t.Fatal(err)
	}
	cached := f.cacheEntries(t, gitDirOf(t, added.Path), false)
	other := filepath.Join(f.tmp, "other")
	run(t, f.primary, "git", "worktree", "add", "-q", "-f", other, "lane/core/k5")
	if err := Remove(ctx, f.env(f.primary), "core-k5", true); err == nil || !strings.Contains(err.Error(), "also checked out") {
		t.Fatalf("remove of a branch checked out twice: %v", err)
	}
	if !exists(added.Path) {
		t.Fatal("the worktree was removed before the branch check")
	}
	allExist(t, cached, true)
}

// Inside a hook GIT_DIR names the primary's git dir; remove must still take the worktree's key.
func TestRemoveIgnoresGitDir(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k5"})
	if err != nil {
		t.Fatal(err)
	}
	primary := f.cacheEntries(t, gitDirOf(t, f.primary), false)
	own := f.cacheEntries(t, gitDirOf(t, added.Path), false)
	t.Setenv("GIT_DIR", filepath.Join(f.primary, ".git"))
	err = Remove(ctx, f.env(f.primary), "core-k5", true)
	_ = os.Unsetenv("GIT_DIR")
	if err != nil {
		t.Fatal(err)
	}
	allExist(t, primary, true)
	allExist(t, own, false)
}

// A worktree whose folder was deleted by hand can still be removed, with its branch.
func TestRemoveAMissingFolder(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "k5"})
	if err != nil {
		t.Fatal(err)
	}
	commit(t, added.Path, "work")
	own := f.cacheEntries(t, gitDirOf(t, added.Path), false)
	if err := os.RemoveAll(added.Path); err != nil {
		t.Fatal(err)
	}
	if err := Remove(ctx, f.env(f.primary), "core-k5", false); err == nil || !strings.Contains(err.Error(), "not in the local main") {
		t.Fatalf("remove of a missing unmerged worktree: %v", err)
	}
	if err := Remove(ctx, f.env(f.primary), "core-k5", true); err != nil {
		t.Fatal(err)
	}
	if run(t, f.primary, "git", "branch", "--list", "lane/core/k5") != "" || strings.Contains(run(t, f.primary, "git", "worktree", "list"), "core-k5") {
		t.Fatal("the branch or the worktree record survived")
	}
	allExist(t, own, false)
}

// An adopted branch is kept unless forced.
func TestRemoveKeepsAnAdoptedBranch(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	run(t, f.primary, "git", "branch", "topic")
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "topic", Adopt: "topic"})
	if err != nil {
		t.Fatal(err)
	}
	commit(t, added.Path, "work")
	if err := Remove(ctx, f.env(f.primary), "core-topic", false); err != nil {
		t.Fatalf("remove of an adopted worktree: %v", err)
	}
	if exists(added.Path) || run(t, f.primary, "git", "branch", "--list", "topic") == "" {
		t.Fatal("the adopted branch was deleted, or the worktree kept")
	}
	again, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "topic", Adopt: "topic"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Remove(ctx, f.env(f.primary), "core-topic", true); err != nil || exists(again.Path) {
		t.Fatal(err)
	}
	if run(t, f.primary, "git", "branch", "--list", "topic") != "" {
		t.Fatal("a forced remove kept the adopted branch")
	}
}

func TestPruneCacheEntries(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	env := f.env(f.primary)
	now := time.Now()
	live, err := Add(ctx, env, AddRequest{Lane: "core", Name: "live"})
	if err != nil {
		t.Fatal(err)
	}
	// The primary's entries have no owner file and are old, but its key is live: kept even under
	// --legacy, and not counted as legacy.
	kept := f.cacheEntries(t, gitDirOf(t, f.primary), true)
	for _, p := range kept {
		if err := os.Chtimes(p, now.Add(-30*24*time.Hour), now.Add(-30*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	kept = append(kept, f.cacheEntries(t, gitDirOf(t, live.Path), false)...)

	// An orphan: a worktree deleted by hand. Its owner names a git dir that is gone.
	orphan, err := Add(ctx, env, AddRequest{Lane: "core", Name: "orphan"})
	if err != nil {
		t.Fatal(err)
	}
	orphans := f.cacheEntries(t, gitDirOf(t, orphan.Path), false)
	if err := os.RemoveAll(orphan.Path); err != nil {
		t.Fatal(err)
	}
	// Another clone's entry: its owner's git dir exists.
	clone := filepath.Join(f.tmp, "clone")
	run(t, f.tmp, "git", "clone", "-q", f.primary, clone)
	kept = append(kept, f.cacheEntries(t, gitDirOf(t, clone), false)...)
	// An owner file that names a gone path which does not hash to its key.
	forged := f.cacheEntries(t, filepath.Join(f.tmp, "gone", ".git"), false)
	if err := os.WriteFile(forged[2], []byte(filepath.Join(f.tmp, "elsewhere", ".git")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, forged...)
	// Legacy entries, with no owner: one old, one new.
	old := f.cacheEntries(t, filepath.Join(f.tmp, "old", ".git"), true)
	for _, p := range old {
		if err := os.Chtimes(p, now.Add(-10*24*time.Hour), now.Add(-10*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	fresh := f.cacheEntries(t, filepath.Join(f.tmp, "fresh", ".git"), true)
	// Names the hook never writes stay.
	others := []string{filepath.Join(f.cache, "notes"), filepath.Join(f.cache, "123-other"), filepath.Join(f.cache, "x123")}
	for _, p := range others {
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	every := slices.Concat(kept, orphans, old, fresh, others)

	dry, err := Prune(ctx, env, PruneOptions{DryRun: true, Now: now})
	if err != nil || len(dry.Removed) != 3 || dry.Bytes == 0 || dry.LegacyKept != 4 || dry.LegacyBytes == 0 {
		t.Fatalf("dry run: %+v, %v", dry, err)
	}
	allExist(t, every, true)

	result, err := Prune(ctx, env, PruneOptions{Now: now})
	if err != nil || len(result.Removed) != 3 || result.LegacyKept != 4 {
		t.Fatalf("prune: %+v, %v", result, err)
	}
	allExist(t, orphans, false)
	allExist(t, slices.Concat(kept, old, fresh, others), true)
	if out := run(t, f.primary, "git", "worktree", "list"); strings.Contains(out, "core-orphan") {
		t.Errorf("git still lists the orphan: %s", out)
	}

	legacy, err := Prune(ctx, env, PruneOptions{Now: now, LegacyOlderThan: 7 * 24 * time.Hour})
	if err != nil || len(legacy.Removed) != 2 || legacy.LegacyKept != 2 {
		t.Fatalf("legacy prune: %+v, %v", legacy, err)
	}
	allExist(t, old, false)
	allExist(t, slices.Concat(kept, fresh, others), true)

	f.cache = filepath.Join(f.cache, "absent")
	if _, err := Prune(ctx, f.env(f.primary), PruneOptions{Now: now}); err != nil {
		t.Fatal(err)
	}
}

func TestPrunePushTreesAndLaneBranches(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	tree := filepath.Join(f.push, "tree.Ab12Cd")
	run(t, f.primary, "git", "worktree", "add", "-q", "--detach", tree, "main")
	stray := filepath.Join(f.push, "tree.Zz99Zz")
	if err := os.Mkdir(stray, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "core", Name: "live"}); err != nil {
		t.Fatal(err)
	}
	run(t, f.primary, "git", "branch", "lane/core/left")

	f.pushHook = true
	result, err := Prune(ctx, f.env(f.primary), PruneOptions{Now: time.Now()})
	if err != nil || len(result.PushTreesKept) != 1 || !exists(tree) {
		t.Fatalf("prune while a pre-push hook runs: %+v, %v", result, err)
	}
	if !slices.Equal(result.LaneBranches, []string{"lane/core/left"}) {
		t.Fatalf("lane branches %v", result.LaneBranches)
	}

	f.pushHook = false
	dry, err := Prune(ctx, f.env(f.primary), PruneOptions{DryRun: true, Now: time.Now()})
	if err != nil || !slices.Equal(dry.Removed, []string{tree}) || !exists(tree) {
		t.Fatalf("dry run: %+v, %v", dry, err)
	}
	result, err = Prune(ctx, f.env(f.primary), PruneOptions{Now: time.Now()})
	if err != nil || !slices.Equal(result.Removed, []string{tree}) || exists(tree) {
		t.Fatalf("prune: %+v, %v", result, err)
	}
	if !exists(stray) || run(t, f.primary, "git", "branch", "--list", "lane/core/left") == "" {
		t.Fatal("prune removed an unregistered folder or a lane branch")
	}
}

func TestList(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	env := f.env(f.primary)
	ahead, err := Add(ctx, env, AddRequest{Lane: "core", Name: "ahead"})
	if err != nil {
		t.Fatal(err)
	}
	commit(t, ahead.Path, "a1")
	commit(t, ahead.Path, "a2")
	f.cacheEntries(t, gitDirOf(t, ahead.Path), false)
	behind, err := Add(ctx, env, AddRequest{Lane: "checks", Name: "behind"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(behind.Path, "one"), []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	commit(t, f.primary, "three")
	// A worktree this command did not make has no lane.
	foreign := filepath.Join(f.tmp, "foreign")
	run(t, f.primary, "git", "worktree", "add", "-q", "--detach", foreign, "main~2")

	rows, err := List(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || !rows[0].Primary || rows[0].Path != f.primary {
		t.Fatalf("rows %+v", rows)
	}
	byName := map[string]Row{}
	for _, r := range rows {
		byName[r.Name] = r
	}
	a, b, x := byName["core-ahead"], byName["checks-behind"], byName["foreign"]
	if a.Lane != "core" || a.Ahead != 2 || a.Behind != 1 || a.Dirty || a.Branch != "lane/core/ahead" || a.HookBytes == 0 || a.Bytes == 0 {
		t.Errorf("ahead row %+v", a)
	}
	if b.Lane != "checks" || b.Ahead != 0 || b.Behind != 1 || !b.Dirty {
		t.Errorf("behind row %+v", b)
	}
	if x.Lane != "" || x.Branch != "" || x.Behind != 2 || x.Ahead != 0 {
		t.Errorf("foreign row %+v", x)
	}
	// The primary's size leaves out the worktrees nested in it.
	if p := rows[0]; p.Ahead != 0 || p.Behind != 0 || p.Dirty || p.Bytes == 0 || p.Bytes >= diskUsage(f.primary, nil) {
		t.Errorf("primary row %+v", p)
	}
}

func TestAddRunsBestEffortOfflineBunInstall(t *testing.T) {
	ctx := context.Background()

	// 1. Without bun.lock, BunInstall is not called.
	f := newFixture(t)
	called := false
	env := f.env(f.primary)
	env.BunInstall = func(context.Context, string) error {
		called = true
		return nil
	}
	if _, err := Add(ctx, env, AddRequest{Lane: "checks", Name: "no-lock"}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("BunInstall ran when worktree has no bun.lock")
	}

	// Commit a bun.lock on main so subsequent worktrees contain it.
	commit(t, f.primary, "bun.lock")

	// 2. With bun.lock and bun on PATH (real hostBunInstall), offline install runs in the worktree dir.
	binDir := filepath.Join(f.tmp, "fake-bun-ok")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(f.tmp, "bun.log")
	bunScript := "#!/usr/bin/env bash\nprintf '%s|%s\\n' \"$PWD\" \"$*\" >" + logFile + "\n"
	if err := os.WriteFile(filepath.Join(binDir, "bun"), []byte(bunScript), 0o700); err != nil {
		t.Fatal(err)
	}
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+origPath)
	f.out.Reset()
	added, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "checks", Name: "bun-ok"})
	if err != nil {
		t.Fatalf("Add with bun on PATH: %v", err)
	}
	gotLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("fake bun did not run: %v", err)
	}
	if want := added.Path + "|install --frozen-lockfile --offline"; strings.TrimSpace(string(gotLog)) != want {
		t.Fatalf("bun invocation = %q, want %q", strings.TrimSpace(string(gotLog)), want)
	}
	if !strings.Contains(f.out.String(), "bun: populated node_modules offline") {
		t.Errorf("expected offline install note, got:\n%s", f.out.String())
	}

	// 3. Offline cache miss (bun exits non-zero) logs a concise note and does NOT fail Add.
	failDir := filepath.Join(f.tmp, "fake-bun-fail")
	if err := os.MkdirAll(failDir, 0o700); err != nil {
		t.Fatal(err)
	}
	failScript := "#!/usr/bin/env bash\necho 'offline cache miss' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(failDir, "bun"), []byte(failScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", failDir+string(os.PathListSeparator)+origPath)
	f.out.Reset()
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "checks", Name: "bun-miss"}); err != nil {
		t.Fatalf("Add must not fail on bun offline cache miss: %v", err)
	}
	if !strings.Contains(f.out.String(), "bun: offline bun install skipped") || !strings.Contains(f.out.String(), "offline cache miss") {
		t.Errorf("expected concise skip note on cache miss, got:\n%s", f.out.String())
	}

	// 4. Zero-Bun host (bun absent from PATH) skips cleanly and does NOT fail Add.
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	noBunDir := filepath.Join(f.tmp, "no-bun-bin")
	if err := os.MkdirAll(noBunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(gitPath, filepath.Join(noBunDir, "git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", noBunDir)
	f.out.Reset()
	if _, err := Add(ctx, f.env(f.primary), AddRequest{Lane: "checks", Name: "bun-absent"}); err != nil {
		t.Fatalf("Add must not fail when bun is absent: %v", err)
	}
	if !strings.Contains(f.out.String(), "bun: not on PATH; skipping offline bun install") {
		t.Errorf("expected absent-bun skip note, got:\n%s", f.out.String())
	}
}
