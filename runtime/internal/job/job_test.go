package job

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

// TestMain lets the test binary act as the detached supervisor, as forge
// stack job _supervise does in a machine.
func TestMain(m *testing.M) {
	if os.Getenv("SOMEWHERE_JOB_TEST_SUPERVISE") == "1" {
		root, id := os.Args[len(os.Args)-2], os.Args[len(os.Args)-1]
		if err := (Store{Root: root}).Supervise(id); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func testStore(t *testing.T) Store {
	t.Helper()
	t.Setenv("SOMEWHERE_JOB_TEST_SUPERVISE", "1")
	boot := filepath.Join(t.TempDir(), "boot_id")
	if err := os.WriteFile(boot, []byte("boot-one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := BootIDPath
	BootIDPath = boot
	t.Cleanup(func() { BootIDPath = previous })
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	// The helper process learns the root from the last argument it is given.
	return Store{Root: root, Executable: executable, SuperviseArgs: []string{"-test.run=^$", root}}
}

func start(t *testing.T, store Store, command ...string) Record {
	t.Helper()
	record, err := store.Start(context.Background(), StartOptions{Dir: t.TempDir(), Command: command})
	if err != nil {
		t.Fatalf("start: %v (%+v)", err, record)
	}
	return record
}

func waitEnd(t *testing.T, store Store, id string) Output {
	t.Helper()
	output, err := store.Wait(context.Background(), id, 0, 0, 20*time.Second, true)
	if err != nil || !output.Job.Terminal() {
		t.Fatalf("wait: %+v err=%v", output, err)
	}
	return output
}

func TestJobReportsProgressThenItsExitStatus(t *testing.T) {
	store := testStore(t)
	record := start(t, store, "sh", "-c", "echo one; sleep 0.5; echo two; exit 3")
	if record.State != StateRunning || record.Child == nil || record.Supervisor == nil {
		t.Fatalf("a confirmed spawn is running: %+v", record)
	}
	progress, err := store.Wait(context.Background(), record.ID, 0, 0, 10*time.Second, false)
	if err != nil || !strings.HasPrefix(progress.Text, "one\n") || progress.Job.Terminal() {
		t.Fatalf("the first wait returns on new output before the end: %+v err=%v", progress, err)
	}
	done := waitEnd(t, store, record.ID)
	if done.Job.State != StateFailed || done.Job.ExitCode == nil || *done.Job.ExitCode != 3 || done.Text != "one\ntwo\n" {
		t.Fatalf("done=%+v", done)
	}
	rest, err := store.Read(record.ID, progress.Next, 0)
	full := "one\ntwo\n"
	if want := full[len(progress.Text):]; err != nil || rest.Text != want || rest.Next != int64(len(full)) {
		t.Fatalf("reading on from the cursor returns only the rest: %+v err=%v", rest, err)
	}
	tail, _ := store.Read(record.ID, -4, 0)
	if tail.Text != "two\n" {
		t.Fatalf("a negative cursor reads from the end: %q", tail.Text)
	}
	if _, err := store.Read(record.ID, 999, 0); err == nil || !strings.Contains(err.Error(), "SW_JOB_CURSOR_INVALID") {
		t.Fatalf("a cursor past the end is rejected: %v", err)
	}
}

func TestJobSucceedsAndASpawnFailureIsNotAnExitCode(t *testing.T) {
	store := testStore(t)
	if done := waitEnd(t, store, start(t, store, "true").ID); done.Job.State != StateSucceeded || *done.Job.ExitCode != 0 {
		t.Fatalf("done=%+v", done.Job)
	}
	missing := start(t, store, "/nonexistent/forge-job-command")
	if missing.State != StateFailed || missing.SpawnError == "" || missing.ExitCode != nil || missing.Child != nil {
		t.Fatalf("a command that never started records a spawn error, not an exit code: %+v", missing)
	}
}

func TestJobRunsDetachedAndCancelStopsItsWholeProcessGroup(t *testing.T) {
	store := testStore(t)
	// The background child ignores SIGTERM, so only the group's SIGKILL after
	// the grace stops it.
	record := start(t, store, "sh", "-c", "(trap '' TERM; sleep 30) & sleep 30; wait")
	if supervisorGroup, err := syscall.Getpgid(record.Supervisor.PID); err != nil || supervisorGroup == syscall.Getpgrp() {
		t.Fatalf("the supervisor must leave the caller's process group: %d err=%v", supervisorGroup, err)
	}
	if err := store.Remove(record.ID); err == nil {
		t.Fatal("a running job must not be removed")
	}
	cancelled, err := store.Cancel(record.ID, 2*time.Second)
	if err != nil || cancelled.State != StateCancelled || cancelled.Signal == "" {
		t.Fatalf("cancelled=%+v err=%v", cancelled, err)
	}
	if err := syscall.Kill(-record.Child.PID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("the job's background child must be stopped too: %v", err)
	}
	if err := store.Remove(record.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Status(record.ID); err == nil {
		t.Fatal("a removed job is gone")
	}
}

func TestJobBecomesUnknownWhenItsSupervisorOrBootIsGone(t *testing.T) {
	store := testStore(t)
	jobDir := filepath.Join(store.Root, "lost")
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// PID 1 with a start time it does not have is a reused PID, not our supervisor.
	if err := writeRecord(jobDir, Record{ID: "lost", State: StateRunning, BootID: "boot-one", Supervisor: &Process{PID: 1, StartTime: "1"}, Created: time.Now().UTC().Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	if record, err := store.Status("lost"); err != nil || record.State != StateUnknown || record.Reason == "" {
		t.Fatalf("record=%+v err=%v", record, err)
	}
	running := start(t, store, "sleep", "30")
	if err := os.WriteFile(BootIDPath, []byte("boot-two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if record, _ := store.Status(running.ID); record.State != StateUnknown || !strings.Contains(record.Reason, "rebooted") {
		t.Fatalf("a reboot makes the outcome unknown, never success: %+v", record)
	}
	_ = syscall.Kill(-running.Child.PID, syscall.SIGKILL)
	// The supervisor records the kill after the test's own Status call; wait
	// for that last write before the temporary store is removed.
	wait.Until(t, 10*time.Second, func() bool {
		record, err := readRecord(filepath.Join(store.Root, running.ID))
		return err == nil && record.Signal != ""
	}, "the supervisor did not record the kill")
	if _, err := store.Status("../escape"); err == nil || !strings.Contains(err.Error(), "SW_JOB_ID_INVALID") {
		t.Fatalf("a path id is rejected: %v", err)
	}
}
