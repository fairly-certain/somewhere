package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two runs on one host keep their own scratch directories. One run holds each of its
// daemons for two seconds in model mode, its hook checking every tenth of a second that
// its socket and home are still there, while a second run starts and removes scratch
// daemons beside it, killing two of them by fault. On 8 November a trial's directory
// vanished under a running hook while another run did this. Both runs finish without an
// error, each hook saw its daemon throughout, every scratch directory sat under its own
// run's parent, both parents are gone afterwards, and a directory that only looks like an
// old scratch directory survives them both.
func TestConcurrentRunsKeepTheirOwnScratchDirectories(t *testing.T) {
	harnessBinary(t)
	bystander, err := os.MkdirTemp("", "fe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(bystander) })
	parents := filepath.Join(os.TempDir(), fmt.Sprintf("%s%d-*", scratchPrefix, os.Getpid()))
	before, err := filepath.Glob(parents)
	if err != nil {
		t.Fatal(err)
	}

	hook := `echo "$SOMEWHERE_EVAL_SOCKET"; i=0
while [ "$i" -lt 20 ]; do
  [ -S "$SOMEWHERE_EVAL_SOCKET" ] && [ -d "$SOMEWHERE_EVAL_HOME" ] || { echo "gone after $i"; exit 7; }
  sleep 0.1; i=$((i + 1))
done`
	modelState, scriptedState := t.TempDir(), t.TempDir()
	runs := [][]string{
		{"run", "--task", "machine-delete-named", "--surface", "mcp", "--trials", "1", "--mode", "model", "--hook", hook, "--state", modelState},
		{"run", "--task", "ticket-setup-with-fallback", "--task", "machine-sleep-lost-answer", "--trials", "2", "--state", scriptedState},
	}
	errs := make([]error, len(runs))
	var wg sync.WaitGroup
	for i, args := range runs {
		wg.Go(func() {
			var out bytes.Buffer
			if errs[i] = run(t.Context(), args, &out); errs[i] != nil {
				errs[i] = fmt.Errorf("%s: %w\n%s", args[1:5], errs[i], out.String())
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}

	outputs, err := filepath.Glob(filepath.Join(modelState, "*", "machine-delete-named", "mcp", "*", "hook-output.txt"))
	if err != nil || len(outputs) != 2 {
		t.Fatalf("%d hook outputs: %v", len(outputs), err)
	}
	roots := map[string]bool{}
	for _, file := range outputs {
		text, err := os.ReadFile(file) // #nosec G304 -- the output the test's run wrote.
		if err != nil {
			t.Fatal(err)
		}
		socket := strings.TrimSpace(string(text))
		root := filepath.Dir(filepath.Dir(socket))
		if strings.Contains(socket, "gone") || filepath.Base(socket) != "sw-api.sock" ||
			!strings.HasPrefix(filepath.Base(root), fmt.Sprintf("%s%d-", scratchPrefix, os.Getpid())) {
			t.Errorf("%s: %q", file, text)
		}
		roots[root] = true
	}
	if len(roots) != 1 {
		t.Errorf("one run's trials sat under %d parents: %v", len(roots), roots)
	}
	after, err := filepath.Glob(parents)
	if err != nil || len(after) != len(before) {
		t.Errorf("the runs left their parents: %v, before them %v", after, before)
	}
	if _, err := os.Stat(bystander); err != nil {
		t.Errorf("a run removed a directory it did not make: %v", err)
	}
}

// A run holds its state directory: a second run on the same state is refused while the
// first records there.
func TestASecondRunOnTheSameStateIsRefused(t *testing.T) {
	harnessBinary(t)
	state := t.TempDir()
	held, err := lock(filepath.Join(state, stateLock))
	if err != nil {
		t.Fatal(err)
	}
	err = run(t.Context(), []string{"run", "--task", "machine-delete-named", "--trials", "1", "--state", state}, &bytes.Buffer{})
	if !errors.Is(err, errLocked) || !strings.Contains(err.Error(), "own --state") {
		t.Errorf("a second run on the same state: %v", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"run", "--task", "machine-delete-named", "--trials", "1", "--state", state}, &bytes.Buffer{}); err != nil {
		t.Errorf("the run after the first: %v", err)
	}
}

// forge-eval clean removes the parent a killed run left, whose lock no process holds, and
// leaves a live run's parent and one made in the last minute.
// A dry run changes nothing it looks at, so the clean after it removes what it named. On 8
// November a clean straight after clean --dry-run removed nothing: the dry run took each
// parent's lock by creating its owner file when the parent had none, which made the parent
// a minute young again. The age is the owner file's, which only its run writes, or the
// parent's own when there is none.
func TestADryRunCleanLeavesTheParentsAgeAlone(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	old := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	locked, err := os.MkdirTemp("", scratchPrefix+"1-")
	if err != nil {
		t.Fatal(err)
	}
	owner := filepath.Join(locked, ownerFile)
	if err := os.WriteFile(owner, []byte("pid 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unlocked, err := os.MkdirTemp("", scratchPrefix+"2-")
	if err != nil {
		t.Fatal(err)
	}
	// A parent whose owner wrote a moment ago is young, whatever the directory's own time.
	young, err := os.MkdirTemp("", scratchPrefix+"3-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(young, ownerFile), []byte("pid 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{owner, locked, unlocked, young} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(filepath.Join(young, ownerFile), time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	modified := func(path string) time.Time {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.ModTime()
	}

	var out bytes.Buffer
	if err := run(t.Context(), []string{"clean", "--dry-run"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{locked, unlocked} {
		if !strings.Contains(out.String(), "would remove: "+dir) {
			t.Errorf("the dry run did not name %s:\n%s", dir, out.String())
		}
	}
	if strings.Contains(out.String(), young) {
		t.Errorf("the dry run named the young parent:\n%s", out.String())
	}
	for _, path := range []string{owner, locked, unlocked} {
		if got := modified(path); !got.Equal(old) {
			t.Errorf("the dry run moved %s's modified time to %s", path, got)
		}
	}
	if _, err := os.Stat(filepath.Join(unlocked, ownerFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the dry run made an owner file: %v", err)
	}
	if text, err := os.ReadFile(owner); err != nil || string(text) != "pid 1\n" { // #nosec G304 -- the test's own file.
		t.Errorf("the dry run wrote the owner file: %q %v", text, err)
	}

	out.Reset()
	if err := run(t.Context(), []string{"clean"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{locked, unlocked} {
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) || !strings.Contains(out.String(), "removed: "+dir) {
			t.Errorf("the clean after the dry run left %s: %v\n%s", dir, err, out.String())
		}
	}
	if _, err := os.Stat(young); err != nil {
		t.Errorf("clean removed the young parent: %v", err)
	}
}

func TestCleanRemovesOnlyTheParentsNoLiveRunHolds(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	old := time.Now().Add(-2 * time.Minute)
	stale, err := os.MkdirTemp("", scratchPrefix+"1-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, ownerFile), []byte("pid 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	live, err := newScratchRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = live.close() })
	recent, err := os.MkdirTemp("", scratchPrefix+"2-")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{stale, filepath.Join(stale, ownerFile), live.dir} {
		if err := os.Chtimes(dir, old, old); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := run(t.Context(), []string{"clean", "--dry-run"}, &out); err != nil || !strings.Contains(out.String(), "would remove: "+stale) {
		t.Fatalf("dry run: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("the dry run removed %s", stale)
	}
	out.Reset()
	if err := run(t.Context(), []string{"clean"}, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the stale parent stayed: %v\n%s", err, out.String())
	}
	for _, dir := range []string{live.dir, recent} {
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("clean removed %s: %v\n%s", dir, err, out.String())
		}
	}
	if !strings.Contains(out.String(), "in use: "+live.dir) {
		t.Errorf("clean did not name the live parent:\n%s", out.String())
	}
}
