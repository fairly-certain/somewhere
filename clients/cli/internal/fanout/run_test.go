package fanout

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var errBroken = errors.New("the machine is gone")

// fakeFleet is machines that live in the test. Each hook may be nil.
type fakeFleet struct {
	mu       sync.Mutex
	up       map[string]bool
	peak     int
	started  []string
	ran      []string // "machine job"
	kept     map[string]int
	dropped  int
	start    func(machine string) error
	startFor time.Duration
	prepare  func(ctx context.Context, machine string) error
	run      func(ctx context.Context, machine, job string) (Result, error)
	unwell   map[string]bool
	healthy  func(ctx context.Context, machine string) bool
	keep     func(job string) error
	destroy  func(machine string) error
	pending  string
}

func newFakeFleet() *fakeFleet {
	return &fakeFleet{up: map[string]bool{}, kept: map[string]int{}, unwell: map[string]bool{}}
}

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (f *fakeFleet) Start(ctx context.Context, machine string) error {
	f.mu.Lock()
	f.started = append(f.started, machine)
	// Counted from the moment it is asked for, as a real one costs from then.
	f.up[machine] = true
	f.peak = max(f.peak, len(f.up))
	f.mu.Unlock()
	if err := pause(ctx, f.startFor); err != nil {
		return err
	}
	if f.start != nil {
		return f.start(machine)
	}
	return nil
}

func (f *fakeFleet) Prepare(ctx context.Context, machine string) (Prepared, error) {
	if f.prepare != nil {
		return Prepared{}, f.prepare(ctx, machine)
	}
	return Prepared{Sync: time.Second}, nil
}

func (f *fakeFleet) Run(ctx context.Context, machine, job string) (Result, error) {
	f.mu.Lock()
	f.ran = append(f.ran, machine+" "+job)
	f.mu.Unlock()
	if f.run != nil {
		return f.run(ctx, machine, job)
	}
	return Result{}, pause(ctx, time.Second)
}

func (f *fakeFleet) Healthy(ctx context.Context, machine string) bool {
	if f.healthy != nil {
		return f.healthy(ctx, machine)
	}
	return !f.unwell[machine]
}

func (f *fakeFleet) Keep(job string, _ Result) error {
	f.mu.Lock()
	f.kept[job]++
	f.mu.Unlock()
	if f.keep != nil {
		return f.keep(job)
	}
	return nil
}

func (f *fakeFleet) Discard(Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropped++
}

func (f *fakeFleet) Destroy(ctx context.Context, machine string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if f.destroy != nil {
		if err := f.destroy(machine); err != nil {
			return "", err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.up, machine)
	return f.pending, nil
}

func jobNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprint(i)
	}
	return names
}

func machineNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("m%d", i+1)
	}
	return names
}

// spares names replacements s1, s2 and so on.
func spares() func() string {
	n := 0
	return func() string { n++; return fmt.Sprintf("s%d", n) }
}

func requireAllKeptOnce(t *testing.T, f *fakeFleet, jobs []string) {
	t.Helper()
	for _, j := range jobs {
		if f.kept[j] != 1 {
			t.Errorf("job %s was kept %d times, want once", j, f.kept[j])
		}
	}
	if len(f.up) != 0 {
		t.Errorf("machines left running: %v", f.up)
	}
}

func TestEveryJobRunsAndEveryMachineIsDestroyed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		jobs := jobNames(40)
		s, err := Run(t.Context(), f, Config{Jobs: jobs, Machines: machineNames(8), Spare: spares()})
		if err != nil || !s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		requireAllKeptOnce(t, f, jobs)
		if len(f.started) != 8 {
			t.Errorf("%d machines started, want 8", len(f.started))
		}
		// 40 one-second jobs on 8 machines: the machines never waited.
		if s.Elapsed != 5*time.Second {
			t.Errorf("took %v, want 5s", s.Elapsed)
		}
		if got := s.Jobs[7].Job; got != "7" {
			t.Errorf("the summary is out of order: job %s in place 7", got)
		}
	})
}

func TestNoMoreMachinesThanJobs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(3), Machines: machineNames(16), Spare: spares()})
		if err != nil || !s.OK() || len(f.started) != 3 {
			t.Fatalf("run: %v, started %v for 3 jobs", err, f.started)
		}
	})
}

// One job is left when its machine fails, and the idle machine takes it: nothing new starts.
func TestNoReplacementWhileAMachineIsFree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.unwell["m1"] = true
		f.run = func(ctx context.Context, machine, _ string) (Result, error) {
			if machine != "m1" {
				return Result{}, pause(ctx, time.Second)
			}
			if err := pause(ctx, 3*time.Second); err != nil {
				return Result{}, err
			}
			return Result{}, errBroken
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(2), Machines: machineNames(2), Spare: spares(), NoCopies: true})
		if err != nil || !s.OK() || len(f.started) != 2 {
			t.Fatalf("run: %v, started %v", err, f.started)
		}
	})
}

// Fast machines finish everything while a slow one is still starting: that start is cancelled
// and the machine still destroyed.
func TestAMachineStillStartingAtTheEndIsDestroyed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.startFor = time.Hour
		early := &earlyFleet{fakeFleet: f}
		s, err := Run(t.Context(), early, Config{Jobs: jobNames(4), Machines: machineNames(2)})
		if err != nil || !s.OK() || s.Elapsed > time.Minute {
			t.Fatalf("run: %v in %v", err, s.Elapsed)
		}
		requireAllKeptOnce(t, f, jobNames(4))
	})
}

// earlyFleet starts m1 at once, whatever startFor says.
type earlyFleet struct{ *fakeFleet }

func (f *earlyFleet) Start(ctx context.Context, machine string) error {
	if machine == "m1" {
		f.mu.Lock()
		f.up[machine] = true
		f.mu.Unlock()
		return nil
	}
	return f.fakeFleet.Start(ctx, machine)
}

func TestAJobMovesWhenItsMachineFailsAndAnotherMachineReplacesIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.unwell["m2"] = true
		f.run = func(ctx context.Context, machine, _ string) (Result, error) {
			if machine == "m2" {
				return Result{}, errBroken
			}
			return Result{}, pause(ctx, time.Second)
		}
		jobs := jobNames(12)
		s, err := Run(t.Context(), f, Config{Jobs: jobs, Machines: machineNames(3), Spare: spares()})
		if err != nil || !s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		requireAllKeptOnce(t, f, jobs)
		if !slices.Contains(f.started, "s1") || slices.Contains(f.started, "s2") {
			t.Errorf("started %v, want one replacement", f.started)
		}
		for _, m := range s.Machines {
			if m.Machine == "m2" && !errors.Is(m.Err, errBroken) {
				t.Errorf("the lost machine's report: %+v", m)
			}
		}
	})
}

// A passing fault, such as one dropped connection, does not cost the machine.
func TestAHealthyMachineSurvivesOneError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		failed := false
		f.run = func(ctx context.Context, _, _ string) (Result, error) {
			f.mu.Lock()
			first := !failed
			failed = true
			f.mu.Unlock()
			if first {
				return Result{}, errBroken
			}
			return Result{}, pause(ctx, time.Second)
		}
		jobs := jobNames(4)
		s, err := Run(t.Context(), f, Config{Jobs: jobs, Machines: machineNames(1), Spare: spares()})
		if err != nil || !s.OK() || len(f.started) != 1 {
			t.Fatalf("run: %v, started %v, %+v", err, f.started, s)
		}
		requireAllKeptOnce(t, f, jobs)
	})
}

func TestAFailingCommandIsRetriedElsewhereThenReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.run = func(ctx context.Context, _, job string) (Result, error) {
			if err := pause(ctx, time.Second); err != nil {
				return Result{}, err
			}
			if job == "2" {
				return Result{Exit: 7, Output: "no such frame"}, nil
			}
			return Result{}, nil
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(5), Machines: machineNames(2), Spare: spares(), Retries: 1})
		if err != nil {
			t.Fatal(err)
		}
		if s.OK() {
			t.Fatal("a job that never succeeded was reported as a success")
		}
		bad := s.Jobs[2]
		if bad.OK || bad.Attempts != 2 || bad.Result.Exit != 7 || bad.Result.Output != "no such frame" {
			t.Errorf("job 2: %+v", bad)
		}
		var on []string
		for _, r := range f.ran {
			if r == "m1 2" || r == "m2 2" {
				on = append(on, r)
			}
		}
		if len(on) != 2 || on[0] == on[1] {
			t.Errorf("job 2 ran as %v, want once on each machine", on)
		}
		if len(f.started) != 2 {
			t.Errorf("a failed command cost a machine: %v", f.started)
		}
		if len(f.up) != 0 {
			t.Errorf("machines left running: %v", f.up)
		}
	})
}

// A job that takes every machine down is given up, and does not use up the whole fleet.
func TestAJobThatKillsMachinesIsGivenUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		for i := range 20 {
			f.unwell[fmt.Sprintf("m%d", i)], f.unwell[fmt.Sprintf("s%d", i)] = true, true
		}
		f.run = func(ctx context.Context, _, job string) (Result, error) {
			if job == "0" {
				return Result{}, errBroken
			}
			return Result{}, pause(ctx, time.Second)
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(12), Machines: machineNames(6), Spare: spares()})
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range s.Jobs {
			if j.OK != (j.Job != "0") {
				t.Errorf("job %s: %+v", j.Job, j)
			}
		}
		if s.Jobs[0].Attempts != maxMachineLosses {
			t.Errorf("job 0 took %d machines, want %d", s.Jobs[0].Attempts, maxMachineLosses)
		}
	})
}

func TestASecondCopyOfTheSlowestJobWins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		first, stopped := true, false
		f.run = func(ctx context.Context, _, job string) (Result, error) {
			f.mu.Lock()
			slow := job == "0" && first
			first = first && !slow
			f.mu.Unlock()
			if slow {
				err := pause(ctx, time.Hour)
				stopped = errors.Is(err, context.Canceled)
				return Result{}, err
			}
			return Result{}, pause(ctx, time.Second)
		}
		jobs := jobNames(6)
		s, err := Run(t.Context(), f, Config{Jobs: jobs, Machines: machineNames(3)})
		if err != nil || !s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		if s.Copies != 1 || s.CopiesWon != 1 || !stopped {
			t.Errorf("copies %d, won %d, slow one stopped %v", s.Copies, s.CopiesWon, stopped)
		}
		if s.Elapsed > 10*time.Second {
			t.Errorf("took %v, so the slow machine held up the run", s.Elapsed)
		}
		requireAllKeptOnce(t, f, jobs)
	})
}

// A slow job that always fails has two copies ending at different times. They must not keep
// replacing each other.
func TestCopiesOfAFailingJobEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.run = func(ctx context.Context, _, job string) (Result, error) {
			if job != "0" {
				return Result{}, pause(ctx, time.Second)
			}
			return Result{Exit: 1}, pause(ctx, 10*time.Second)
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(6), Machines: machineNames(4), Retries: 1})
		if err != nil || s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		if got := s.Jobs[0].Attempts; got > 4 || s.Elapsed > time.Minute {
			t.Errorf("%d attempts in %v, want at most two copies of two tries", got, s.Elapsed)
		}
	})
}

// Jobs of the same length are not copied: by the time one is late, it is over.
func TestJobsOnTimeAreNotCopied(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(5), Machines: machineNames(4)})
		if err != nil || !s.OK() || s.Copies != 0 {
			t.Fatalf("run: %v, %d copies", err, s.Copies)
		}
	})
}

func TestNoCopiesIsObeyed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.run = func(ctx context.Context, _, job string) (Result, error) {
			if job == "0" {
				return Result{}, pause(ctx, time.Minute)
			}
			return Result{}, pause(ctx, time.Second)
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(4), Machines: machineNames(3), NoCopies: true})
		if err != nil || !s.OK() || len(f.ran) != 4 {
			t.Fatalf("run: %v, ran %v", err, f.ran)
		}
	})
}

func TestCancelStopsTheJobsAndDestroysEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, keep := range []bool{false, true} {
			f := newFakeFleet()
			ctx, cancel := context.WithCancel(t.Context())
			time.AfterFunc(2500*time.Millisecond, cancel)
			s, err := Run(ctx, f, Config{Jobs: jobNames(50), Machines: machineNames(4), Spare: spares(), Keep: keep})
			if !errors.Is(err, context.Canceled) || s.OK() {
				t.Fatalf("run: %v", err)
			}
			if s.Elapsed != 2500*time.Millisecond {
				t.Errorf("stopped after %v", s.Elapsed)
			}
			if want := map[bool]int{false: 0, true: 4}[keep]; len(f.up) != want {
				t.Errorf("keep=%v left %d machines, want %d", keep, len(f.up), want)
			}
			if len(f.kept) != 8 {
				t.Errorf("%d jobs kept, want the 8 that finished", len(f.kept))
			}
			if len(f.started) != 4 {
				t.Errorf("a cancelled run started replacements: %v", f.started)
			}
		}
	})
}

func TestASetupThatFailsIsNotReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.prepare = func(context.Context, string) error { return Final(errors.New("setup exited with 1")) }
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(9), Machines: machineNames(3), Spare: spares()})
		if err != nil || s.OK() || len(f.started) != 3 || len(f.up) != 0 {
			t.Fatalf("run: %v, started %v, up %v", err, f.started, f.up)
		}
		if s.Jobs[0].Err == nil || s.Machines[0].Err == nil {
			t.Errorf("no reason given: %+v %+v", s.Jobs[0], s.Machines[0])
		}
	})
}

func TestAMachineThatWillNotGoIsNamed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.destroy = func(machine string) error {
			if machine == "m2" {
				return errBroken
			}
			return nil
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(4), Machines: machineNames(2)})
		if err != nil || !s.OK() {
			t.Fatal(err)
		}
		if s.Machines[1].Destroyed || !errors.Is(s.Machines[1].DestroyErr, errBroken) || !s.Machines[0].Destroyed {
			t.Errorf("machines: %+v", s.Machines)
		}
	})
}

// Files that cannot be written here end the run: no other machine would do better.
func TestAFaultOnThisHostEndsTheRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		full := errors.New("no space left on device")
		f.keep = func(string) error { return full }
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(100), Machines: machineNames(2), Spare: spares()})
		if !errors.Is(err, full) || s.OK() || s.Elapsed > 3*time.Second || len(f.up) != 0 {
			t.Fatalf("run: %v in %v, up %v", err, s.Elapsed, f.up)
		}
	})
}

// A machine starts its next job while the last one's files come over, one lot at a time.
func TestCollectionDoesNotHoldUpTheNextJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		var mu sync.Mutex
		fetching, most, broken := 0, 0, true
		f.run = func(ctx context.Context, _, job string) (Result, error) {
			return Result{Fetch: func(ctx context.Context) (Result, error) {
				mu.Lock()
				fetching++
				most = max(most, fetching)
				fail := job == "1" && broken
				if fail {
					broken = false
				}
				mu.Unlock()
				err := pause(ctx, time.Second)
				mu.Lock()
				fetching--
				mu.Unlock()
				if fail {
					err = errBroken
				}
				return Result{Files: 1}, err
			}}, pause(ctx, time.Second)
		}
		jobs := jobNames(5)
		s, err := Run(t.Context(), f, Config{Jobs: jobs, Machines: machineNames(1), NoCopies: true})
		if err != nil || !s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		// Job 1's files were lost on the way, so it ran twice: six runs and one last fetch.
		if s.Elapsed != 7*time.Second || most != 1 {
			t.Errorf("took %v with %d collections at once, want 7s and 1", s.Elapsed, most)
		}
		requireAllKeptOnce(t, f, jobs)
	})
}

// A machine whose files never arrive is lost like one whose jobs fail, though every command on
// it succeeds. Only jobs whose files came count for a machine.
func TestAMachineWhoseFilesNeverArriveIsLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.run = func(ctx context.Context, machine, _ string) (Result, error) {
			return Result{Fetch: func(ctx context.Context) (Result, error) {
				if machine == "m1" {
					return Result{}, errBroken
				}
				return Result{Files: 1}, pause(ctx, time.Second)
			}}, pause(ctx, time.Second)
		}
		jobs := jobNames(12)
		s, err := Run(t.Context(), f, Config{Jobs: jobs, Machines: machineNames(2), NoCopies: true})
		if err != nil || !s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		requireAllKeptOnce(t, f, jobs)
		if bad, good := s.Machines[0], s.Machines[1]; !errors.Is(bad.Err, errBroken) || bad.Jobs != 0 || good.Err != nil || good.Jobs != 12 {
			t.Errorf("machines: %+v", s.Machines)
		}
		onBad := 0
		for _, r := range f.ran {
			if strings.HasPrefix(r, "m1 ") {
				onBad++
			}
		}
		if onBad > 3 {
			t.Errorf("the broken machine was given %d jobs", onBad)
		}
	})
}

// Files that come over slower than the jobs make them must not pile up on the machine's disk.
func TestUncollectedFilesAreBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		var mu sync.Mutex
		onDisk, most := 0, 0
		f.run = func(ctx context.Context, _, _ string) (Result, error) {
			mu.Lock()
			onDisk++
			most = max(most, onDisk)
			mu.Unlock()
			return Result{Fetch: func(ctx context.Context) (Result, error) {
				err := pause(ctx, 10*time.Second)
				mu.Lock()
				onDisk--
				mu.Unlock()
				return Result{Files: 1}, err
			}}, pause(ctx, time.Second)
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(20), Machines: machineNames(1), NoCopies: true})
		if err != nil || !s.OK() || most > 3 {
			t.Fatalf("run: %v, %d jobs' files on the machine at once", err, most)
		}
	})
}

// The Fleet keeps a job's archive until Fetch is called, so that is called for a copy that lost
// while its files waited their turn too.
func TestFilesOfALostCopyAreLetGo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		var mu sync.Mutex
		fetched := map[string]int{}
		f.run = func(ctx context.Context, machine, job string) (Result, error) {
			result := Result{Fetch: func(ctx context.Context) (Result, error) {
				mu.Lock()
				fetched[machine+" "+job]++
				mu.Unlock()
				if machine == "m1" {
					// Too slow to stop, so that the ones behind it still wait when they have lost.
					_ = pause(context.WithoutCancel(ctx), 30*time.Second)
				}
				return Result{}, ctx.Err()
			}}
			return result, pause(ctx, time.Second)
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(8), Machines: machineNames(2)})
		if err != nil || !s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		for _, r := range f.ran {
			if fetched[r] != 1 {
				t.Errorf("%s: files asked for %d times, want once", r, fetched[r])
			}
		}
	})
}

// With Keep, a machine from before the run is the user's and stays, whatever goes wrong. One the
// run made goes when it is of no use.
func TestKeepNeverDestroysAMachineFromBefore(t *testing.T) {
	for name, tc := range map[string]struct {
		setUp func(f *fakeFleet, cancel func())
	}{
		"setup fails": {func(f *fakeFleet, _ func()) {
			f.prepare = func(context.Context, string) error { return Final(errors.New("setup exited with 1")) }
		}},
		"a start fails": {func(f *fakeFleet, _ func()) { f.start = func(string) error { return errBroken } }},
		"every job fails": {func(f *fakeFleet, _ func()) {
			f.unwell = map[string]bool{"m1": true, "m2": true}
			f.run = func(context.Context, string, string) (Result, error) { return Result{}, errBroken }
		}},
		"cancelled while the folder is sent": {func(f *fakeFleet, cancel func()) {
			f.prepare = func(ctx context.Context, _ string) error {
				cancel()
				return pause(ctx, time.Hour)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				for _, keep := range []bool{true, false} {
					f := newFakeFleet()
					ctx, cancel := context.WithCancel(t.Context())
					tc.setUp(f, cancel)
					s, _ := Run(ctx, f, Config{Jobs: jobNames(4), Machines: machineNames(2), Keep: keep, Existing: map[string]bool{"m1": true}})
					cancel()
					if f.up["m1"] != keep || f.up["m2"] || s.Machines[0].Destroyed == keep {
						t.Errorf("keep=%v: still up %v, reported %+v", keep, f.up, s.Machines)
					}
				}
			})
		})
	}
}

// The results are given out when the last job ends, not once the machines are gone.
func TestResultsComeBeforeTheMachinesGo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.destroy = func(string) error { return pause(context.Background(), 20*time.Second) }
		began, calls := time.Now(), 0
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(4), Machines: machineNames(2), Finished: func(s Summary) {
			calls++
			if took := time.Since(began); took != 2*time.Second || !s.OK() || len(s.Machines) != 2 || s.Machines[0].Jobs+s.Machines[1].Jobs != 4 {
				t.Errorf("after %v: %+v", took, s)
			}
		}})
		if err != nil || calls != 1 || s.Worked != 2*time.Second || s.Elapsed != 22*time.Second {
			t.Errorf("run: %v, %d calls, worked %v of %v", err, calls, s.Worked, s.Elapsed)
		}

		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second/2, cancel)
		_, err = Run(ctx, newFakeFleet(), Config{Jobs: jobNames(4), Machines: machineNames(2), Finished: func(Summary) {
			t.Error("a run that was cancelled was called finished")
		}})
		if !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
}

func TestAMachineStillGoingIsNotCalledDestroyed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		f.pending = "op_1"
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(1), Machines: machineNames(1)})
		if m := s.Machines[0]; err != nil || m.Destroyed || m.Destroying != "op_1" || m.DestroyErr != nil {
			t.Errorf("run: %v, %+v", err, m)
		}
	})
}

// Concurrent Run and Fetch failures on the same machine during an swd restart share one
// Healthy check instead of earning two strikes and cancelling up.
func TestConcurrentFailuresCoalesceHealthCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		fetchStarted := make(chan struct{})
		inHealthy := make(chan struct{})
		releaseHealthy := make(chan struct{})
		var (
			mu          sync.Mutex
			healthCalls int
			failedRun   bool
			failedFetch bool
		)
		f.healthy = func(ctx context.Context, _ string) bool {
			mu.Lock()
			healthCalls++
			first := healthCalls == 1
			mu.Unlock()
			if first {
				close(inHealthy)
				<-releaseHealthy
			}
			if ctx.Err() != nil {
				t.Errorf("health check context was cancelled while in flight: %v", ctx.Err())
				return false
			}
			return true
		}
		f.run = func(ctx context.Context, _, job string) (Result, error) {
			if job == "0" {
				mu.Lock()
				fail := !failedFetch
				failedFetch = true
				mu.Unlock()
				if fail {
					return Result{Fetch: func(context.Context) (Result, error) {
						close(fetchStarted)
						<-inHealthy
						return Result{}, errBroken
					}}, nil
				}
			}
			if job == "1" {
				mu.Lock()
				fail := !failedRun
				failedRun = true
				mu.Unlock()
				if fail {
					<-fetchStarted
					return Result{}, errBroken
				}
			}
			return Result{}, pause(ctx, time.Second)
		}

		var (
			s   Summary
			err error
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s, err = Run(t.Context(), f, Config{Jobs: jobNames(3), Machines: machineNames(1), Spare: spares(), NoCopies: true})
		}()

		<-inHealthy
		synctest.Wait()
		close(releaseHealthy)
		<-done

		if err != nil || !s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		if len(f.started) != 1 || s.Machines[0].Err != nil {
			t.Errorf("machine was lost during concurrent restart failures: started=%v machine=%+v", f.started, s.Machines[0])
		}
		if healthCalls != 1 {
			t.Errorf("Healthy called %d times, want 1", healthCalls)
		}
	})
}

func TestEventOrderingAndNoClearingWithoutMachines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var emptyEvents []EventKind
		if _, err := Run(t.Context(), newFakeFleet(), Config{
			Jobs: nil, Machines: machineNames(2),
			Report: func(e Event) { emptyEvents = append(emptyEvents, e.Kind) },
		}); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(emptyEvents, EventClearing) {
			t.Errorf("emitted EventClearing with zero jobs: %v", emptyEvents)
		}

		f := newFakeFleet()
		f.start = func(string) error { return Final(errBroken) }
		var failedStartEvents []EventKind
		if _, err := Run(t.Context(), f, Config{
			Jobs: jobNames(2), Machines: machineNames(1),
			Report: func(e Event) { failedStartEvents = append(failedStartEvents, e.Kind) },
		}); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(failedStartEvents, EventClearing) {
			t.Errorf("emitted EventClearing after all machines were already destroyed: %v", failedStartEvents)
		}

		var seq []string
		f = newFakeFleet()
		f.run = func(ctx context.Context, machine, _ string) (Result, error) {
			if machine == "m1" {
				return Result{}, pause(ctx, time.Second)
			}
			return Result{}, pause(ctx, time.Hour)
		}
		if _, err := Run(t.Context(), f, Config{
			Jobs: jobNames(1), Machines: machineNames(2),
			Report:   func(e Event) { seq = append(seq, string(e.Kind)) },
			Finished: func(Summary) { seq = append(seq, "finished") },
		}); err != nil {
			t.Fatal(err)
		}
		idx := func(want string) int {
			i := slices.Index(seq, want)
			if i < 0 {
				t.Fatalf("missing %q in %v", want, seq)
			}
			return i
		}
		doneAt, finishedAt, clearingAt, destroyedAt := idx(string(EventDone)), idx("finished"), idx(string(EventClearing)), idx(string(EventDestroyed))
		if !(doneAt < finishedAt && finishedAt < clearingAt && clearingAt < destroyedAt) {
			t.Errorf("event order %v: want job_done < finished < clearing < machine_destroyed", seq)
		}
	})
}

func TestFinalStartFailureStopsPeers(t *testing.T) {
	t.Run("before any machine is ready", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeFleet()
			var mu sync.Mutex
			failedOnce := false
			f.prepare = func(ctx context.Context, _ string) error {
				mu.Lock()
				first := !failedOnce
				failedOnce = true
				mu.Unlock()
				if first {
					return Final(errBroken)
				}
				return pause(ctx, time.Hour)
			}
			s, err := Run(t.Context(), f, Config{Jobs: jobNames(8), Machines: machineNames(4), Spare: spares()})
			if err != nil || s.OK() {
				t.Fatalf("run: %v %+v", err, s)
			}
			if s.Elapsed > time.Minute {
				t.Errorf("took %v, want peer machines stopped immediately on final error", s.Elapsed)
			}
			if len(f.started) != 4 || len(f.up) != 0 {
				t.Errorf("started %v, up %v", f.started, f.up)
			}
			if !errors.Is(s.Jobs[0].Err, errBroken) {
				t.Errorf("job 0 err = %v, want %v", s.Jobs[0].Err, errBroken)
			}
		})
	})

	t.Run("after a machine is ready", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFakeFleet()
			f.prepare = func(ctx context.Context, machine string) error {
				if machine == "m2" {
					if err := pause(ctx, 500*time.Millisecond); err != nil {
						return err
					}
					return Final(errBroken)
				}
				return nil
			}
			s, err := Run(t.Context(), f, Config{Jobs: jobNames(4), Machines: machineNames(2), Spare: spares()})
			if err != nil || !s.OK() {
				t.Fatalf("run: %v %+v", err, s)
			}
			if len(f.started) != 2 || len(f.up) != 0 {
				t.Errorf("started %v, up %v", f.started, f.up)
			}
		})
	})
}

func TestSpeculativeCopyFailuresCountOncePerRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFleet()
		var mu sync.Mutex
		job0Attempts := 0
		f.run = func(ctx context.Context, _, job string) (Result, error) {
			if job != "0" {
				return Result{}, pause(ctx, time.Second)
			}
			mu.Lock()
			job0Attempts++
			attemptNum := job0Attempts
			mu.Unlock()
			if attemptNum <= 2 {
				if err := pause(ctx, 10*time.Second); err != nil {
					return Result{}, err
				}
				return Result{Exit: 1}, nil
			}
			return Result{}, pause(ctx, time.Second)
		}
		s, err := Run(t.Context(), f, Config{Jobs: jobNames(6), Machines: machineNames(3), Retries: 1})
		if err != nil || !s.OK() {
			t.Fatalf("run: %v %+v", err, s)
		}
		if s.Copies != 1 || s.Jobs[0].Attempts != 3 {
			t.Errorf("copies=%d attempts=%d, want 1 copy and 3 attempts", s.Copies, s.Jobs[0].Attempts)
		}
	})
}

func TestSlowestUsesCachedMedianAndActiveSingleJobs(t *testing.T) {
	r := &run{
		singleRunning: map[*job]struct{}{},
		took:          []time.Duration{5 * time.Second, 1 * time.Second, 3 * time.Second},
	}
	if got, wait := r.slowest("m1"); got != nil || wait != 0 {
		t.Fatalf("empty singleRunning: got %v, %v", got, wait)
	}
	if r.medianAt != 0 {
		t.Errorf("medianAt = %d, want 0 when no single-copy job is active", r.medianAt)
	}
	j := &job{
		idx:     0,
		report:  JobReport{Job: "0"},
		running: []*attempt{{on: &MachineReport{Machine: "m2"}, started: time.Now().Add(-10 * time.Second)}},
	}
	r.trackSingle(j)
	if got, wait := r.slowest("m1"); got != j || wait != 0 {
		t.Fatalf("slowest(m1) = %v, %v; want %v, 0", got, wait, j)
	}
	if r.medianAt != 3 || r.median != 3*time.Second {
		t.Errorf("cached median = (%d, %v), want (3, 3s)", r.medianAt, r.median)
	}
	if got, wait := r.slowest("m2"); got != nil || wait != 0 {
		t.Errorf("slowest(m2) = %v, %v; want nil, 0", got, wait)
	}
	j.copied = true
	r.trackSingle(j)
	if len(r.singleRunning) != 0 {
		t.Errorf("singleRunning has %d entries after copy, want 0", len(r.singleRunning))
	}
}
