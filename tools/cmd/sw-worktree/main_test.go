package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/worktree"
)

func TestUsageErrors(t *testing.T) {
	env := worktree.Env{Dir: t.TempDir()}
	for _, args := range [][]string{
		nil,
		{"frobnicate"},
		{"add", "--colour", "red"},
		{"add", "--lane", "core", "--name", "k5", "extra"},
		{"remove"},
		{"remove", "a", "b"},
		{"list", "x"},
		{"prune", "--dry-run", "x"},
		{"prune", "--legacy"},
		{"prune", "--older-than", "7"},
		{"prune", "--incremental-days", "4000"},
		{"prune", "--primary-target-budget-gb", "2000000"},
		{"prune", "--total-target-budget-gb", "2000000"},
		{"prune", "--go-cache-budget-gb", "-1"},
		{"prune", "--go-mod-cache-budget-gb", "-1"},
	} {
		if err := run(context.Background(), args, env, &bytes.Buffer{}, time.Now()); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Errorf("run %q: %v", args, err)
		}
	}
}

// The make targets pass --force and --dry-run for the value 1 only, and refuse any other value.
func TestMakeTargetsActOnOne(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	for _, c := range []struct {
		args, want string
		fails      bool
	}{
		{args: "worktree-add LANE=core NAME=k5", want: `add --lane "core" --name "k5"` + "\n"},
		{args: "worktree-add LANE=core NAME=k5 REMOTE=boat-dev", want: `add --lane "core" --name "k5" --remote`},
		{args: "worktree-add LANE=core NAME=k5 REMOTE=boat-dev", want: `remove "core-k5" || true`},
		{args: "worktree-remove NAME=x", want: `remove  "x"`},
		{args: "worktree-remove NAME=x FORCE=1", want: `remove --force "x"`},
		{args: "worktree-remove NAME=x FORCE=0", fails: true},
		{args: "worktree-remove NAME=x FORCE=yes", fails: true},
		{args: "worktree-prune", want: "prune --target-budget-gb \"25\" --primary-target-budget-gb \"60\" --total-target-budget-gb \"80\" --incremental-days \"3\" --go-cache-budget-gb \"15\" --go-mod-cache-budget-gb \"15\"  \n"},
		{args: "worktree-prune TARGET_BUDGET_GB=12", want: "prune --target-budget-gb \"12\""},
		{args: "worktree-prune PRIMARY_TARGET_BUDGET_GB=90 TOTAL_TARGET_BUDGET_GB=50 INCREMENTAL_DAYS=0 GO_CACHE_BUDGET_GB=5 GO_MOD_CACHE_BUDGET_GB=7", want: "--primary-target-budget-gb \"90\" --total-target-budget-gb \"50\" --incremental-days \"0\" --go-cache-budget-gb \"5\" --go-mod-cache-budget-gb \"7\""},
		{args: "worktree-prune DRY_RUN=1", want: "--go-mod-cache-budget-gb \"15\"  --dry-run"},
		{args: "worktree-prune DOCKER_VOLUMES=0", want: "--go-mod-cache-budget-gb \"15\" --docker-volumes=false \n"},
		{args: "worktree-prune DRY_RUN=0", fails: true},
		{args: "worktree-prune DOCKER_VOLUMES=1", fails: true},
	} {
		cmd := exec.Command("make", append([]string{"-n", "-s", "-C", "../../.."}, strings.Fields(c.args)...)...)
		out, err := cmd.CombinedOutput()
		if c.fails {
			if err == nil {
				t.Errorf("make %s ran: %s", c.args, out)
			}
			continue
		}
		if err != nil || !strings.Contains(string(out), c.want) {
			t.Errorf("make %s: %v: %q, want %q", c.args, err, out, c.want)
		}
	}
}

func TestSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 3 << 29: "1.5 GiB", 5 << 40: "5.0 TiB"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %s, want %s", n, got, want)
		}
	}
}

// TestCycle adds, lists, removes and prunes through the command in a scratch repository.
func TestCycle(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(tmp, "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"} {
		t.Setenv(v, "")
		_ = os.Unsetenv(v)
	}
	for k, v := range map[string]string{
		"GIT_CONFIG_GLOBAL": empty, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
		"GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
	} {
		t.Setenv(k, v)
	}
	primary := filepath.Join(tmp, "repo")
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	git(tmp, "init", "-q", "-b", "main", primary)
	if err := os.WriteFile(filepath.Join(primary, ".gitignore"), []byte(".claude/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(primary, "add", ".gitignore")
	git(primary, "commit", "-q", "-m", "one")

	free := 100 * worktree.GiB
	env := worktree.Env{Dir: primary, CacheRoot: filepath.Join(tmp, "cache"), FreeBytes: func(string) (uint64, error) { return free, nil }}
	ctx := context.Background()
	var out bytes.Buffer
	err = run(ctx, []string{"add", "--lane", "core", "--name", "k5"}, env, &out, time.Now())
	if err == nil || !strings.Contains(err.Error(), "floor of 150 GiB") {
		t.Fatalf("add on a full disk: %v", err)
	}
	if err := run(ctx, []string{"add", "--lane", "core", "--name", "k5", "--min-free-gb", "50"}, env, &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(primary, ".claude", "worktrees", "core-k5")
	for _, want := range []string{"path:   " + path, "branch: lane/core/k5", "sccache: not set up for this user"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("add printed %q, want %q", out.String(), want)
		}
	}

	out.Reset()
	if err := run(ctx, []string{"list"}, env, &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(out.String()), "\n"); len(lines) != 3 ||
		!strings.HasPrefix(lines[1], "(primary)") || !strings.Contains(lines[2], "lane/core/k5  core") {
		t.Fatalf("list:\n%s", out.String())
	}
	out.Reset()
	if err := run(ctx, []string{"list", "--json"}, env, &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	var rows []worktree.Row
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil || len(rows) != 2 || rows[1].Lane != "core" {
		t.Fatalf("list --json: %v\n%s", err, out.String())
	}

	out.Reset()
	if err := run(ctx, []string{"remove", "core-k5"}, env, &out, time.Now()); err != nil || !strings.Contains(out.String(), "deleted worktree "+path) {
		t.Fatalf("remove: %v\n%s", err, out.String())
	}
	out.Reset()
	if err := run(ctx, []string{"prune", "--dry-run"}, env, &out, time.Now()); err != nil || !strings.Contains(out.String(), "would remove 0 entries") {
		t.Fatalf("prune: %v\n%s", err, out.String())
	}

	// The host's other caches: a fake go and docker; a dry run says what each would do.
	gocache := filepath.Join(tmp, "gocache")
	if err := os.MkdirAll(gocache, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gocache, "data"), make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	var ran []string
	env.Go = func(_ context.Context, args ...string) (string, error) {
		ran = append(ran, "go "+strings.Join(args, " "))
		return gocache, nil
	}
	env.Docker = func(_ context.Context, args ...string) (string, error) {
		ran = append(ran, "docker "+strings.Join(args, " "))
		return strings.Repeat("a", 64) + "\nnamed\n", nil
	}
	out.Reset()
	if err := run(ctx, []string{"prune", "--dry-run", "--go-cache-budget-gb", "0", "--go-mod-cache-budget-gb", "0", "--incremental-days", "0"}, env, &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "would remove 1 anonymous Docker volumes that no container uses") || strings.Contains(out.String(), "go build cache") || strings.Contains(out.String(), "go module cache") {
		t.Fatalf("prune with docker:\n%s", out.String())
	}
	out.Reset()
	if err := run(ctx, []string{"prune", "--dry-run", "--docker-volumes=false"}, env, &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "go build cache "+gocache+": 0.0 GiB, under the budget of 15 GiB") || !strings.Contains(out.String(), "go module cache "+gocache+": 0.0 GiB, under the budget of 15 GiB") || strings.Contains(out.String(), "Docker") {
		t.Fatalf("prune with go:\n%s", out.String())
	}
	for _, r := range ran {
		if strings.Contains(r, "prune") || strings.Contains(r, "clean") {
			t.Fatalf("a dry run ran %s", r)
		}
	}
}

func TestAddRemoteFlag(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(tmp, "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"} {
		t.Setenv(v, "")
		_ = os.Unsetenv(v)
	}
	for k, v := range map[string]string{
		"GIT_CONFIG_GLOBAL": empty, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
		"GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
	} {
		t.Setenv(k, v)
	}
	primary := filepath.Join(tmp, "repo")
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	git(tmp, "init", "-q", "-b", "main", primary)
	if err := os.WriteFile(filepath.Join(primary, ".gitignore"), []byte(".claude/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(primary, "add", ".gitignore")
	git(primary, "commit", "-q", "-m", "one")

	free := 150 * worktree.GiB
	env := worktree.Env{Dir: primary, CacheRoot: filepath.Join(tmp, "cache"), FreeBytes: func(string) (uint64, error) { return free, nil }}
	ctx := context.Background()

	// Without --remote, 150 GiB free is refused due to the 40 GiB default reserve.
	if err := run(ctx, []string{"add", "--lane", "core", "--name", "r1"}, env, &bytes.Buffer{}, time.Now()); err == nil || !strings.Contains(err.Error(), "floor of 150 GiB") {
		t.Fatalf("local add with 150 GiB free: %v", err)
	}

	// With --remote and no --reserve-gb, reserve defaults to 0 GiB and output notes remote builds.
	var out bytes.Buffer
	if err := run(ctx, []string{"add", "--lane", "core", "--name", "r1", "--remote"}, env, &out, time.Now()); err != nil {
		t.Fatalf("remote add with 150 GiB free: %v", err)
	}
	if !strings.Contains(out.String(), "cargo:  remote sandbox builds (--remote; 0 GiB local target reserve)") {
		t.Fatalf("remote add output:\n%s", out.String())
	}

	// MinFreeGiB floor still applies with --remote.
	free = 149 * worktree.GiB
	if err := run(ctx, []string{"add", "--lane", "core", "--name", "r2", "--remote"}, env, &bytes.Buffer{}, time.Now()); err == nil || !strings.Contains(err.Error(), "floor of 150 GiB") {
		t.Fatalf("remote add with 149 GiB free: %v", err)
	}

	// Explicit --reserve-gb 10 is honored with --remote.
	free = 155 * worktree.GiB
	if err := run(ctx, []string{"add", "--lane", "core", "--name", "r3", "--remote", "--reserve-gb", "10"}, env, &bytes.Buffer{}, time.Now()); err == nil || !strings.Contains(err.Error(), "after 10 GiB") {
		t.Fatalf("remote add with --reserve-gb 10 and 155 GiB free: %v", err)
	}
	free = 160 * worktree.GiB
	out.Reset()
	if err := run(ctx, []string{"add", "--lane", "core", "--name", "r3", "--remote", "--reserve-gb", "10"}, env, &out, time.Now()); err != nil {
		t.Fatalf("remote add with --reserve-gb 10 and 160 GiB free: %v", err)
	}
	wantPath := filepath.Join(primary, ".claude", "worktrees", "core-r3")
	if !strings.Contains(out.String(), "cargo:  the worktree builds into its own "+wantPath+"/target") {
		t.Fatalf("remote add with explicit reserve > 0 output:\n%s", out.String())
	}
}

func TestMakeWorktreeAddRemotePreservesExitCodeAndTrustedRemove(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(tmp, "gitconfig")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"} {
		t.Setenv(v, "")
		_ = os.Unsetenv(v)
	}
	for k, v := range map[string]string{
		"GIT_CONFIG_GLOBAL": empty, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
		"GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
	} {
		t.Setenv(k, v)
	}

	loopMk, err := filepath.Abs("../../mk/loop.mk")
	if err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(tmp, "repo")
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	git(tmp, "init", "-q", "-b", "main", primary)
	if err := os.MkdirAll(filepath.Join(primary, "tools", "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(primary, ".gitignore"), []byte(".claude/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(primary, "Makefile"), []byte("GO ?= go\ninclude "+loopMk+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rdevLog := filepath.Join(tmp, "rdev.log")
	rdevScript := `#!/usr/bin/env bash
set -euo pipefail
printf 'primary-rdev:%s\n' "$*" >>"$TEST_RDEV_LOG"
if [ "$1" = "up" ]; then
  exit 23
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(primary, "tools", "scripts", "remote-dev.sh"), []byte(rdevScript), 0o755); err != nil {
		t.Fatal(err)
	}
	git(primary, "add", "-A")
	git(primary, "commit", "-q", "-m", "init")

	cargoLog := filepath.Join(tmp, "cargo.log")
	fakeCargo := filepath.Join(tmp, "fake-cargo.sh")
	fakeCargoScript := `#!/usr/bin/env bash
set -euo pipefail
printf 'cargo:%s\n' "$*" >>"$TEST_CARGO_LOG"
# args: run --quiet --locked -p sw-worktree -- <add|remove> ...
case "${7:-}" in
  add)
    mkdir -p "$TEST_PRIMARY/.claude/worktrees/core-k5"
    ;;
  remove)
    rm -rf "$TEST_PRIMARY/.claude/worktrees/core-k5"
    ;;
esac
`
	if err := os.WriteFile(fakeCargo, []byte(fakeCargoScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. worktree-add with REMOTE=boat-dev must preserve remote-dev.sh up's exit code (23)
	//    and still roll back the created worktree.
	cmd := exec.Command("make", "-C", primary, "CARGO="+fakeCargo, "worktree-add", "LANE=core", "NAME=k5", "REMOTE=boat-dev")
	cmd.Env = append(os.Environ(), "TEST_RDEV_LOG="+rdevLog, "TEST_CARGO_LOG="+cargoLog, "TEST_PRIMARY="+primary)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("worktree-add unexpectedly succeeded when remote-dev.sh up exited 23:\n%s", out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *exec.ExitError, got %T (%v)", err, err)
	}
	// GNU make exits 2 when a recipe command exits non-zero; verify the recipe printed exit 23
	// and rolled back, AND verify directly in bash that the recipe itself exits 23.
	if !strings.Contains(string(out), "worktree-add: remote-dev.sh up failed (exit 23); rolling back worktree core-k5") {
		t.Fatalf("expected exit 23 rollback banner, got:\n%s", out)
	}
	cargoLogBytes, err := os.ReadFile(cargoLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cargoLogBytes), "cargo:run --quiet --locked -p sw-worktree -- remove core-k5") {
		t.Fatalf("expected rollback remove call in cargo log, got:\n%s", cargoLogBytes)
	}
	if _, statErr := os.Stat(filepath.Join(primary, ".claude", "worktrees", "core-k5")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected core-k5 worktree to be rolled back, stat err=%v", statErr)
	}

	// 2. worktree-remove must NEVER execute the worktree's own tools/scripts/remote-dev.sh,
	//    always invoking the primary checkout's tools/scripts/remote-dev.sh down instead.
	wtDir := filepath.Join(primary, ".claude", "worktrees", "core-k6")
	git(primary, "worktree", "add", "-q", "-b", "lane/core/k6", wtDir)
	wtGitDirOut, err := exec.Command("git", "-C", wtDir, "rev-parse", "--absolute-git-dir").CombinedOutput()
	if err != nil {
		t.Fatalf("rev-parse git-dir: %v: %s", err, wtGitDirOut)
	}
	wtGitDir := strings.TrimSpace(string(wtGitDirOut))
	if err := os.WriteFile(filepath.Join(wtGitDir, "sw-remote-dev.env"), []byte("REMOTE_DEV_TARGET='boat-dev/rdev-k6'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tamperedMarker := filepath.Join(tmp, "wt-tampered")
	tamperedScript := "#!/usr/bin/env bash\ntouch '" + tamperedMarker + "'\nexit 0\n"
	if err := os.WriteFile(filepath.Join(wtDir, "tools", "scripts", "remote-dev.sh"), []byte(tamperedScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rdevLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rmCmd := exec.Command("make", "-C", primary, "CARGO="+fakeCargo, "worktree-remove", "NAME=core-k6")
	rmCmd.Env = append(os.Environ(), "TEST_RDEV_LOG="+rdevLog, "TEST_CARGO_LOG="+cargoLog, "TEST_PRIMARY="+primary)
	rmOut, err := rmCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("worktree-remove failed: %v\n%s", err, rmOut)
	}
	if _, statErr := os.Stat(tamperedMarker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("worktree-remove executed untrusted worktree tools/scripts/remote-dev.sh!")
	}
	rdevLogBytes, err := os.ReadFile(rdevLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rdevLogBytes), "primary-rdev:down") {
		t.Fatalf("expected primary tools/scripts/remote-dev.sh down to run, got:\n%s", rdevLogBytes)
	}
}
