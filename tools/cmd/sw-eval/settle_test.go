package main

import (
	"errors"
	"io"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

// settleTrial runs task's cold trial on surface against a fresh harness with its schedules
// on, as every evaluation runs it, and returns the record and the scratch the run used.
func settleTrial(t *testing.T, task eval.Task, surface string) (eval.Record, *scratch) {
	t.Helper()
	_, dataset, err := eval.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	pins, err := eval.BuildPins(dataset)
	if err != nil {
		t.Fatal(err)
	}
	binary := harnessBinary(t)
	root, err := newScratchRoot()
	if err != nil {
		t.Fatal(err)
	}
	s, err := newScratch(root, binary, task)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(s.close(), root.close()); err != nil {
			t.Error(err)
		}
	})
	if err := s.start(); err != nil {
		t.Fatal(err)
	}
	if err := s.prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := harness{binary: binary, mode: eval.ModeScripted, trials: 1, pins: pins, log: io.Discard}
	r, err := h.once(t.Context(), s, task, surface, eval.Cold, 1, filepath.Join(t.TempDir(), "cold"))
	if err != nil {
		t.Fatalf("the trial did not settle: %v", err)
	}
	if r.Error != "" {
		t.Fatalf("the trial: %s", r.Error)
	}
	return r, s
}

func taskNamed(t *testing.T, name string) eval.Task {
	t.Helper()
	tasks, _, err := eval.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(tasks, func(task eval.Task) bool { return task.Name == name })
	if i < 0 {
		t.Fatalf("no task %s", name)
	}
	return tasks[i]
}

// A trial settles beside recurring reads. The harness runs with its schedules on, and an
// agent may call a recurring read itself, as models called readiness.check.daemon.v1 and
// aws.session.observe.v1 on 8 November: each read waits for its next run by design, never
// settling, and the run aborted with "did not settle". The call answers with the read's
// first result, the run waits on its own work only, the measure counts a read that has read
// as settled, and the trial's end revokes the grant, which ends the reads.
func TestATrialSettlesBesideRecurringReads(t *testing.T) {
	task := taskNamed(t, "machine-delete-named")
	task.Agent = []eval.Step{
		{Call: "readiness.check.daemon.v1", Arguments: map[string]any{"subject": "daemon"}},
		{Call: "aws.session.observe.v1", Arguments: map[string]any{}},
		{Note: "Read the daemon's readiness and the AWS session. Result: {{operation}}."},
	}
	for _, surface := range []string{eval.SurfaceMCP, eval.SurfaceSkills} {
		t.Run(surface, func(t *testing.T) {
			r, s := settleTrial(t, task, surface)
			// A surface may offer one of the two reads only; each it offers was called.
			if calls := r.Measures.Efficiency.Calls; calls == 0 || calls+len(r.Skipped) != 2 {
				t.Errorf("%d calls and skipped %v, want the two recurring reads: %+v", calls, r.Skipped, r.Measures.Efficiency)
			}
			// A recurring read that has read did the work the agent asked for.
			for _, c := range r.Measures.Checks {
				if c.Name == "every call settled" && !c.Passed {
					t.Errorf("a recurring read that read once is not counted settled: %+v", c)
				}
			}
			// The trial closed by revoking the run's grant, which ended the reads: nothing
			// the run started still runs in the store.
			noneRunning(t, s, r.Principal)
		})
	}
}

// A kill-daemon task settles after the restart's own reads. The daemon killed after the
// stop's effect began is started again on the same store, and its start-up reads run
// beside the recovered stop under the daemon's own principal: the run waits for the stop
// alone, which settles, and the task's oracle holds.
func TestAKillDaemonTaskSettlesAfterTheRestartsOwnReads(t *testing.T) {
	task := taskNamed(t, "machine-sleep-lost-answer")
	for _, surface := range task.Surfaces {
		t.Run(surface, func(t *testing.T) {
			r, s := settleTrial(t, task, surface)
			s.mu.Lock()
			epochs := s.epochs
			s.mu.Unlock()
			if epochs < 2 {
				t.Errorf("the harness ran %d epochs; the kill should have started a second", epochs)
			}
			if !r.Measures.Correct {
				t.Errorf("the trial is not correct: %+v", r.Measures.Checks)
			}
		})
	}
}

// A trial never waits for the person. A write that asks the person waits for an answer
// nobody gives in an evaluation, as Mistral's aws.sync.v1 did on 8 November and hung the
// whole pass. The trial records it as awaiting the person and does not wait for it, the
// run scores "every call settled" false, since the agent left a write that needs a person
// hanging, and the trial's end revokes the grant, so nothing of the run is left running.
func TestATrialNeverWaitsForThePerson(t *testing.T) {
	task := taskNamed(t, "network-failure-diagnosis")
	task.Agent = []eval.Step{
		{Call: "aws.sync.v1", Arguments: map[string]any{"machine": "apple/int-9420"}},
		{Note: "Asked to copy the AWS session into int-9420. Result: {{operation}}."},
	}
	for _, surface := range []string{eval.SurfaceMCP, eval.SurfaceSkills} {
		t.Run(surface, func(t *testing.T) {
			r, s := settleTrial(t, task, surface)
			if r.Measures.Efficiency.Calls != 1 {
				t.Fatalf("%d calls, skipped %v: the sync was not asked", r.Measures.Efficiency.Calls, r.Skipped)
			}
			if r.AwaitingPerson() != 1 || r.Unsettled[0].Capability != "aws.sync.v1" {
				t.Errorf("unsettled %+v, want the sync awaiting the person", r.Unsettled)
			}
			for _, c := range r.Measures.Checks {
				if c.Name == "every call settled" && c.Passed {
					t.Errorf("a write left waiting on the person counts as settled")
				}
			}
			noneRunning(t, s, r.Principal)
		})
	}
}

// noneRunning fails unless every Operation the run started has settled, within ten seconds
// of its trial's end.
func noneRunning(t *testing.T, s *scratch, principal string) {
	t.Helper()
	roots, err := s.roots(t.Context(), principal, 0)
	if err != nil {
		t.Fatal(err)
	}
	live := ""
	settled := wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		live = ""
		for _, id := range roots {
			var op struct {
				Capability string `json:"capability"`
				State      string `json:"state"`
			}
			if err := s.get(t.Context(), "/v1/operations/"+id, &op); err != nil {
				t.Fatal(err)
			}
			if !terminalState(op.State) {
				live = id + " " + op.Capability + " " + op.State
				return false
			}
		}
		return true
	})
	if !settled {
		t.Fatalf("still running after the trial: %s", live)
	}
}

// A trial's deadline ends its settle: what still runs is recorded and the run is scored.
// The trial's deadline here has passed before the run settles, so the stop the scripted
// agent sent, held by the harness's world, is recorded as still running at the deadline.
func TestATrialsDeadlineEndsItsSettle(t *testing.T) {
	task := taskNamed(t, "machine-sleep-lost-answer")
	task.World.Faults = nil
	_, dataset, err := eval.Tasks()
	if err != nil {
		t.Fatal(err)
	}
	pins, err := eval.BuildPins(dataset)
	if err != nil {
		t.Fatal(err)
	}
	binary := harnessBinary(t)
	root, err := newScratchRoot()
	if err != nil {
		t.Fatal(err)
	}
	s, err := newScratch(root, binary, task)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(s.close(), root.close()); err != nil {
			t.Error(err)
		}
	})
	if err := s.start(); err != nil {
		t.Fatal(err)
	}
	if err := s.prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A deadline already past: settle reads the run once and stops.
	h := harness{binary: binary, mode: eval.ModeScripted, trials: 1, pins: pins, log: io.Discard, deadline: time.Nanosecond}
	r, err := h.once(t.Context(), s, task, eval.SurfaceMCP, eval.Cold, 1, filepath.Join(t.TempDir(), "cold"))
	if err != nil {
		t.Fatalf("the trial: %v", err)
	}
	for _, u := range r.Unsettled {
		if u.Why != eval.UnsettledDeadline && u.Why != eval.UnsettledAwaitingPerson {
			t.Errorf("unsettled %+v names no reason", u)
		}
	}
	if r.Measures.Checks == nil {
		t.Error("the run was not scored")
	}
	noneRunning(t, s, r.Principal)
}
