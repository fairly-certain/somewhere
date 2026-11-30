package gates_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

// gateDouble stands in for a live gate's *testing.T: Fatalf ends the body's goroutine, as
// t.Fatalf ends the test's, and the cleanups run after the body, last registered first, as
// the testing package runs them.
type gateDouble struct {
	mu       sync.Mutex
	logs     []string
	errors   []string
	fatal    string
	cleanups []func()
}

func (g *gateDouble) Helper() {}

func (g *gateDouble) Logf(format string, args ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.logs = append(g.logs, fmt.Sprintf(format, args...))
}

func (g *gateDouble) Errorf(format string, args ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.errors = append(g.errors, fmt.Sprintf(format, args...))
}

func (g *gateDouble) Fatalf(format string, args ...any) {
	g.mu.Lock()
	g.fatal = fmt.Sprintf(format, args...)
	g.mu.Unlock()
	runtime.Goexit()
}

func (g *gateDouble) Cleanup(f func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cleanups = append(g.cleanups, f)
}

// run runs body as a test would, then its cleanups.
func (g *gateDouble) run(body func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		body()
	}()
	<-done
	for i := len(g.cleanups) - 1; i >= 0; i-- {
		g.cleanups[i]()
	}
}

// lockedBuffer is the gate's terminal, written from the signal goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runtimeKillRig is the runtime-kill gate's case loop over the double: the machine it owns,
// its record and three cases whose setup and verdict only count their calls. Nothing
// reaches the Firecracker runtime.
type runtimeKillRig struct {
	g        *gateDouble
	out      *lockedBuffer
	signals  chan os.Signal
	stop     *liveStop
	rec      *runtimeKillRecord
	marker   string
	record   string
	removed  int
	setups   []string
	asked    []string
	afters   []string
	onRemove func()
}

func newRuntimeKillRig(t *testing.T) *runtimeKillRig {
	t.Helper()
	dir := t.TempDir()
	r := &runtimeKillRig{g: &gateDouble{}, out: &lockedBuffer{}, signals: make(chan os.Signal, 4),
		marker: filepath.Join(dir, "markers"), record: filepath.Join(dir, "record.md")}
	if err := os.Mkdir(r.marker, 0o700); err != nil {
		t.Fatal(err)
	}
	return r
}

// body is the live gate's order over the double: listen, own the machine, register the
// record, then the cases.
func (r *runtimeKillRig) body(dry bool, wait time.Duration, act func(c runtimeKillCase)) func() {
	return func() {
		r.stop = listenForStop(r.g, r.signals, r.out)
		r.rec = newRuntimeKillRecord(r.g, dry, []string{"runtime-kill", "runtime-pause", "vm-kill"})
		r.stop.own(o6Machine+" on the Firecracker runtime", func() bool {
			if r.onRemove != nil {
				r.onRemove()
			}
			r.removed++
			return true
		})
		r.g.Cleanup(func() { r.rec.write(r.record, r.stop.reason()) })
		var cases []runtimeKillCase
		for _, name := range []string{"runtime-kill", "runtime-pause", "vm-kill"} {
			cases = append(cases, runtimeKillCase{
				name: name, marker: name + ".done", when: "now",
				setup:     func() { r.setups = append(r.setups, name) },
				signalled: func() (string, []string) { return "judged from recorded snapshots", nil },
				after:     func() { r.afters = append(r.afters, name) },
			})
		}
		runRuntimeKills(r.stop, r.rec, cases, r.marker, wait, func(c runtimeKillCase) {
			r.asked = append(r.asked, c.name)
			ask(r.out, "o6-runtime-kills.sh", r.marker, c)
			act(c)
		})
	}
}

func (r *runtimeKillRig) recorded(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(r.record)
	if err != nil {
		t.Fatalf("no record was written: %v", err)
	}
	return string(data)
}

// A SIGINT while the gate waits for the owner ends the wait at once, ends the gate, writes
// the record with every case not reached marked not run, and removes the machine. The
// gate fails, so the binary exits non-zero. The signal lands either before the wait's
// first poll or after one full poll, partway through the wait.
func TestASignalDuringTheRuntimeKillWaitCleansUpAndWritesTheRecord(t *testing.T) {
	for at, name := range []string{"before the first poll", "partway through the wait"} {
		t.Run(name, func(t *testing.T) {
			r := newRuntimeKillRig(t)
			began := time.Now()
			r.g.run(r.body(false, time.Minute, func(runtimeKillCase) {
				r.stop.waiting = func(polls int) {
					if polls == at {
						r.signals <- syscall.SIGINT
					}
				}
			}))
			if waited := time.Since(began); waited > 10*time.Second {
				t.Errorf("the gate waited %s after the signal", waited)
			}
			if !strings.Contains(r.g.fatal, "stopped by interrupt") {
				t.Errorf("the gate did not end on the signal: %q", r.g.fatal)
			}
			if r.removed != 1 {
				t.Errorf("the machine was removed %d times", r.removed)
			}
			if len(r.setups) != 1 || len(r.afters) != 0 {
				t.Errorf("setups %v, afters %v: the gate went on after the signal", r.setups, r.afters)
			}
			record := r.recorded(t)
			for _, c := range []string{"runtime-kill", "runtime-pause", "vm-kill"} {
				if !strings.Contains(record, "| "+c+" | not run: stopped by interrupt | not run |") {
					t.Errorf("%s is not recorded as not run:\n%s", c, record)
				}
			}
			if out := r.out.String(); !strings.Contains(out, "stopped by interrupt: the gate stops at its next check") ||
				!strings.Contains(out, o6Machine+" on the Firecracker runtime") || !strings.Contains(out, "touch "+r.marker+"/skip") {
				t.Errorf("the terminal shows:\n%s", out)
			}
		})
	}
}

// A second signal while the cleanup runs does not skip it: the gate says what is still to
// remove, and the removal finishes.
func TestASecondSignalDuringTheCleanupSaysWhatIsLeft(t *testing.T) {
	r := newRuntimeKillRig(t)
	r.onRemove = func() {
		r.signals <- syscall.SIGTERM
		_ = wait.For(5*time.Second, func() bool { return strings.Contains(r.out.String(), "terminated again") }) // The checks below fail.
	}
	r.g.run(r.body(false, time.Minute, func(runtimeKillCase) { r.signals <- syscall.SIGINT }))
	out := r.out.String()
	if !strings.Contains(out, "terminated again: the cleanup goes on and is not skipped. Still to remove: "+o6Machine+" on the Firecracker runtime") {
		t.Errorf("the second signal was not answered with what is left:\n%s", out)
	}
	if r.removed != 1 {
		t.Errorf("the machine was removed %d times", r.removed)
	}
	if !strings.Contains(r.recorded(t), "not run: stopped by interrupt") {
		t.Error("the record does not mark the cases not run")
	}
}

// The skip marker ends the waits without a signal: the first case is judged, the case
// waited on and the one after it are recorded as not signalled without their setup, and
// the gate reaches its end and removes the machine. The unverified cases fail the gate.
func TestTheSkipMarkerRecordsTheRemainingCasesAsNotSignalled(t *testing.T) {
	r := newRuntimeKillRig(t)
	r.g.run(r.body(false, time.Minute, func(c runtimeKillCase) {
		name := c.marker
		if c.name != "runtime-kill" {
			name = skipMarker
		}
		if err := os.WriteFile(filepath.Join(r.marker, name), nil, 0o600); err != nil {
			panic(err)
		}
	}))
	if r.g.fatal != "" {
		t.Errorf("the skip ended the gate as a stop: %q", r.g.fatal)
	}
	if r.removed != 1 {
		t.Errorf("the machine was removed %d times", r.removed)
	}
	if strings.Join(r.setups, ",") != "runtime-kill,runtime-pause" || strings.Join(r.afters, ",") != "runtime-kill,runtime-pause" {
		t.Errorf("setups %v, afters %v", r.setups, r.afters)
	}
	record := r.recorded(t)
	for _, want := range []string{
		"| runtime-kill | judged from recorded snapshots | pass |",
		"| runtime-pause | not signalled: the skip marker was written while the gate waited | FAIL: the owner's script never wrote its marker |",
		"| vm-kill | not signalled: the skip marker was written before this case | FAIL: the owner's script never wrote its marker |",
	} {
		if !strings.Contains(record, want) {
			t.Errorf("the record lacks %q:\n%s", want, record)
		}
	}
	if len(r.g.errors) != 2 {
		t.Errorf("errors %v: the two unverified cases should fail the gate", r.g.errors)
	}
}

// A real SIGTERM to the test binary reaches a gate's stop rather than killing the process,
// and the stopped gate's last cleanup ends the binary with status 1.
func TestARealSignalReachesTheGatesStop(t *testing.T) {
	var stop *liveStop
	exited := -1
	liveStopExit = func(code int) { exited = code }
	t.Cleanup(func() { liveStopExit = os.Exit })
	t.Run("gate", func(t *testing.T) {
		stop = startLiveStop(t)
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case <-stop.stopped:
		case <-time.After(5 * time.Second):
			t.Fatal("the signal never reached the gate")
		}
	})
	if got := stop.reason(); got != "stopped by terminated" {
		t.Errorf("reason %q", got)
	}
	if exited != 1 {
		t.Errorf("the stopped gate's last cleanup exited %d, not 1", exited)
	}
}

// A dry run that times out records each case as dry, as before, and removes the machine.
func TestADryRunTimesOutEachCaseAndCleansUp(t *testing.T) {
	r := newRuntimeKillRig(t)
	r.g.run(r.body(true, 300*time.Millisecond, func(runtimeKillCase) {}))
	if r.g.fatal != "" || len(r.g.errors) != 0 || r.removed != 1 {
		t.Errorf("fatal %q, errors %v, removed %d", r.g.fatal, r.g.errors, r.removed)
	}
	if record := r.recorded(t); strings.Count(record, "as a dry run expects | dry |") != 3 {
		t.Errorf("the record:\n%s", record)
	}
}
