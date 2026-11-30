package landqueue

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A check that commits or edits in the worktree leaves the branch changed under the queue:
// the land records changed-during-check, moves nothing, records no pass and resets nothing,
// so neither the commit nor the edit is lost.
func TestABranchChangedDuringItsCheckIsLeftAlone(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		commit bool
		fail   bool
	}{
		{name: "commit and edit, then fail", commit: true, fail: true},
		{name: "edit, then pass"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			dir := f.branch("k", map[string]string{"k.txt": "k\n"})
			main := f.rev("main")
			check := func(context.Context, string, Tier, io.Writer) error {
				if c.commit {
					f.commit(dir, "feat: during the check", map[string]string{"during.txt": "d\n"})
				}
				f.write(dir, map[string]string{"a.txt": "edited during the check\n"})
				if c.fail {
					return errors.New("a test failed")
				}
				return nil
			}
			tip := ""
			rec, err := f.queue(func(ctx context.Context, d string, tier Tier, out io.Writer) error {
				err := check(ctx, d, tier, out)
				tip = f.git(dir, "rev-parse", "HEAD")
				return err
			}).Land(t.Context(), "k", Smoke)
			if err == nil || rec.Result != ChangedDuringCheck || !strings.Contains(rec.Detail, "a.txt") {
				t.Fatalf("record %+v, error %v", rec, err)
			}
			if f.rev("main") != main || f.git(dir, "rev-parse", "HEAD") != tip {
				t.Fatalf("main moved or the branch was reset\n%s", f.out)
			}
			if data, _ := os.ReadFile(filepath.Join(dir, "a.txt")); string(data) != "edited during the check\n" {
				t.Fatalf("the edit is lost: %q", data)
			}
			if passes, _ := readJSONLines[pass](filepath.Join(f.state(), passesFile), io.Discard); len(passes) != 0 {
				t.Fatalf("a pass was recorded: %+v", passes)
			}
		})
	}
}

// A tip with the generated trailer that changes more than the register indexes is someone's
// work: the land refuses and drops nothing.
func TestAHandWrittenCommitWithTheTrailerIsNotDropped(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.branch("k", map[string]string{"k.txt": "k\n"})
	f.write(dir, map[string]string{"work.txt": "work\n"})
	f.git(dir, "add", "work.txt")
	f.git(dir, "commit", "-q", "-m", "feat: work\n\nSw-Generated: registers")
	tip := f.git(dir, "rev-parse", "HEAD")
	main := f.rev("main")
	rec, err := f.queue(passing).Land(t.Context(), "k", Smoke)
	if err == nil || rec.Result != Refused || !strings.Contains(rec.Detail, "work.txt") {
		t.Fatalf("record %+v, error %v", rec, err)
	}
	if f.git(dir, "rev-parse", "HEAD") != tip || f.rev("main") != main {
		t.Fatal("the branch or main moved")
	}
}

// The commit after generation holds the register indexes alone; a file the generator left
// beside them stays uncommitted and stops the land.
func TestTheGeneratedCommitHoldsOnlyTheIndexes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.branch("k", map[string]string{"k.txt": "k\n"})
	main := f.rev("main")
	q := f.queue(passing)
	q.Generate = func(ctx context.Context, dir string, out io.Writer) error {
		if err := listingIndex(ctx, dir, out); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "stray.txt"), []byte("stray\n"), 0o600)
	}
	rec, err := q.Land(t.Context(), "k", Smoke)
	if err == nil || rec.Result != ChangedDuringCheck || !strings.Contains(rec.Detail, "stray.txt") {
		t.Fatalf("record %+v, error %v", rec, err)
	}
	if files := f.git(dir, "show", "--name-only", "--format=", "HEAD"); files != generatedFiles[0] {
		t.Fatalf("the generated commit holds %q", files)
	}
	if _, err := os.Stat(filepath.Join(dir, "stray.txt")); err != nil || f.rev("main") != main {
		t.Fatalf("the stray file is gone or main moved: %v", err)
	}
}

// A land waits for a running check of the same branch, so the check's restore never puts
// the branch behind a main the land moved.
func TestALandWaitsForACheckOfTheSameBranch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dir := f.branch("k", map[string]string{"k.txt": "k\n"})
	f.commit(f.primary, "docs: on main", map[string]string{"main.txt": "m\n"})
	main := f.rev("main")
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	q := f.queue(func(context.Context, string, Tier, io.Writer) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
			return errors.New("the check's test failed")
		}
		return nil
	})
	var wg sync.WaitGroup
	var checkErr, landErr error
	wg.Go(func() { _, checkErr = q.Check(t.Context(), "k", Smoke) })
	<-started
	landed := make(chan struct{})
	wg.Go(func() {
		defer close(landed)
		_, landErr = q.Land(t.Context(), "k", Smoke)
	})
	select {
	case <-landed:
		t.Fatalf("the land ran during the check: %v\n%s", landErr, f.out)
	case <-time.After(300 * time.Millisecond):
	}
	if f.rev("main") != main {
		t.Fatal("main moved during the check")
	}
	close(release)
	wg.Wait()
	if checkErr == nil || landErr != nil {
		t.Fatalf("check %v, land %v\n%s", checkErr, landErr, f.out)
	}
	if tip := f.git(dir, "rev-parse", "HEAD"); tip != f.rev("main") {
		t.Fatalf("branch at %s, main at %s: want the landed branch at main", tip, f.rev("main"))
	}
}

// After a kill -9 of a land, its check's process group runs on; the next land ends it before
// it restores the branch.
func TestRecoveryEndsTheKilledLandsCheck(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.branch("k", map[string]string{"k.txt": "k\n"})
	f.branch("other", map[string]string{"other.txt": "o\n"})
	orphan := exec.Command("sh", "-c", "sleep 60 & wait")
	orphan.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := orphan.Start(); err != nil {
		t.Fatal(err)
	}
	reaped := make(chan struct{})
	go func() {
		_ = orphan.Wait()
		close(reaped)
	}()
	t.Cleanup(func() { _ = syscall.Kill(-orphan.Process.Pid, syscall.SIGKILL) })
	dir := filepath.Join(f.root, "k")
	tip := f.git(dir, "rev-parse", "HEAD")
	s := state{f.state()}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.writeInProgress(inProgress{Branch: "k", Worktree: dir, Orig: tip, Head: tip, PID: deadPID(t), Group: orphan.Process.Pid}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.queue(passing).Land(t.Context(), "other", Smoke); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	select {
	case <-reaped:
	case <-time.After(5 * time.Second):
		t.Fatal("the killed land's check still runs")
	}
	if recs := f.records(); len(recs) != 2 || !strings.Contains(recs[0].Detail, "ended process group "+strconv.Itoa(orphan.Process.Pid)) {
		t.Fatalf("records %+v", recs)
	}
}

// A queue killed after it started a check and before it recorded the check's group closes the
// gate's pipe without its line: the shell exits and the check never runs.
func TestACheckTheQueueDidNotRecordNeverRuns(t *testing.T) {
	t.Parallel()
	ran := filepath.Join(t.TempDir(), "ran")
	hold, release, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", gate, "forge-land-check", "touch", ran)
	cmd.ExtraFiles = []*os.File{hold}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = hold.Close()
	_ = release.Close() // the queue died: no line
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 125 {
		t.Fatalf("the gate exited %v, want 125", err)
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Fatalf("the check ran: %v", err)
	}
}

// A land records its check's process group in land-in-progress.json before the check runs:
// runGroup's gate holds the command until the group is written. The check still polls for a
// non-zero group, a bounded number of times, so a regression of the gate fails here rather
// than racing.
func TestALandRecordsItsChecksGroup(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.branch("k", map[string]string{"k.txt": "k\n"})
	var seen inProgress
	check := CommandCheck(func(Tier) []string {
		file := filepath.Join(f.state(), inProgressFile)
		poll := "i=0; until grep -q '\"group\": *[1-9]' " + file + "; do i=$((i+1)); [ $i -lt 100000 ] || exit 1; done; "
		return []string{"sh", "-c", poll + "cat " + file + " >" + filepath.Join(f.root, "seen.json")}
	})
	if _, err := f.queue(check).Land(t.Context(), "k", Smoke); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	data, err := os.ReadFile(filepath.Join(f.root, "seen.json"))
	if err != nil || json.Unmarshal(data, &seen) != nil || seen.Group <= 1 {
		t.Fatalf("land-in-progress.json during the check: %s, %v", data, err)
	}
}

// A line cut short in passes.jsonl or lands.jsonl is skipped with a warning, and the next
// record starts on a line of its own.
func TestACutLineIsSkippedAndTheNextRecordIsWhole(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.branch("k", map[string]string{"k.txt": "k\n"})
	s := state{f.state()}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{passesFile, landsFile} {
		if err := os.WriteFile(s.path(name), []byte(`{"at":"2026-11-17T00:00:00Z","result":"landed"}`+"\n"+`{"at":"2026-11-1`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.queue(passing).Land(t.Context(), "k", Smoke); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	recs := f.records()
	if len(recs) != 2 || recs[1].Result != Landed || recs[1].Branch != "k" {
		t.Fatalf("records %+v", recs)
	}
	passes, err := readJSONLines[pass](s.path(passesFile), io.Discard)
	if err != nil || len(passes) != 2 || passes[1].Branch != "k" {
		t.Fatalf("passes %+v, %v", passes, err)
	}
	if !strings.Contains(f.out.String(), "skipping line 2") {
		t.Fatalf("no warning:\n%s", f.out)
	}
}

// git runs in a process group of its own, so a Ctrl-C in the terminal does not reach it.
func TestGitRunsInItsOwnProcessGroup(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	out, err := git(f.primary, "-c", "alias.pgid=!ps -o pgid= -p $$", "pgid")
	if err != nil {
		t.Fatal(err)
	}
	pgid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("ps printed %q", out)
	}
	if pgid == syscall.Getpgrp() {
		t.Fatalf("git ran in the queue's process group %d", pgid)
	}
}
