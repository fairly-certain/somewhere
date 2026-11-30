package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/checktier"
)

// stepFunc runs one step with its output to out and answers its error. The real one starts
// the step's command in a process group of its own; the tests give fakes.
type stepFunc func(ctx context.Context, step checktier.Step, out io.Writer) error

// status is what became of one step.
type status int

const (
	notRun status = iota
	passed
	failed
	// skipped: an earlier step of its chain failed or was skipped.
	skipped
	// stopped: a critical failure or an interrupt ended it while it ran.
	stopped
)

// execution runs a plan's steps by group: first serially, then rust and go at once, each
// serially within itself, then last serially. A critical failure ends the steps running and
// leaves the rest not run; any other failure is collected, and only the later steps of its
// chain are skipped.
type execution struct {
	tier  checktier.Tier
	steps []checktier.Step
	run   stepFunc

	mu       sync.Mutex
	out      io.Writer
	status   []status
	took     []time.Duration
	errs     []string        // a failed step's error
	broken   map[string]bool // chains with a failed or skipped step
	critical int             // the index of the critical step that failed, or -1
	active   int             // groups running now
	cancel   context.CancelFunc
}

func execute(ctx context.Context, tier checktier.Tier, steps []checktier.Step, out io.Writer, run stepFunc) (passedAll bool) {
	e := &execution{tier: tier, steps: steps, run: run, out: out, status: make([]status, len(steps)),
		took: make([]time.Duration, len(steps)), errs: make([]string, len(steps)), broken: map[string]bool{}, critical: -1}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	e.cancel = cancel
	start := time.Now()
	for _, phase := range checktier.Phases {
		var wg sync.WaitGroup
		e.mu.Lock()
		e.active = len(phase)
		e.mu.Unlock()
		for _, group := range phase {
			wg.Add(1)
			go func() {
				defer wg.Done()
				e.group(runCtx, group)
			}()
		}
		wg.Wait()
	}
	return e.summary(ctx, time.Since(start))
}

// group runs the steps of one group in order.
func (e *execution) group(ctx context.Context, group checktier.Group) {
	defer func() {
		e.mu.Lock()
		e.active--
		e.mu.Unlock()
	}()
	for i, step := range e.steps {
		if step.Group != group {
			continue
		}
		e.mu.Lock()
		switch {
		case ctx.Err() != nil:
			e.mu.Unlock()
			continue
		case step.Chain != "" && e.broken[step.Chain]:
			e.status[i] = skipped
			e.mu.Unlock()
			continue
		}
		// A step streams when no other group runs: nothing else can print meanwhile.
		live := e.active == 1
		if live {
			_, _ = fmt.Fprintf(e.out, "%s: %s %s\n", e.tier, e.label(i), step.Command())
		}
		e.mu.Unlock()

		var buffer bytes.Buffer
		stream := &lockedWriter{e: e}
		var w io.Writer = &buffer
		if live {
			w = stream
		}
		began := time.Now()
		err := e.run(ctx, step, w)
		took := time.Since(began)

		e.mu.Lock()
		e.took[i] = took
		note := ""
		switch {
		case err == nil:
			e.status[i] = passed
		case errors.Is(err, errOutputHeld):
			e.status[i] = passed
			note = " (" + err.Error() + ")"
		case ctx.Err() != nil:
			e.status[i] = stopped
		default:
			e.status[i] = failed
			e.errs[i] = err.Error()
			note = " (" + err.Error() + ")"
		}
		if e.status[i] != passed && step.Chain != "" {
			e.broken[step.Chain] = true
		}
		word := map[status]string{passed: "passed", failed: "failed", stopped: "stopped"}[e.status[i]]
		if live {
			// The next line starts on a line of its own, whatever the step printed last.
			if stream.last != 0 && stream.last != '\n' {
				_, _ = e.out.Write([]byte{'\n'})
			}
			_, _ = fmt.Fprintf(e.out, "%s: %s %s in %s%s\n", e.tier, e.label(i), word, round(took), note)
		} else {
			_, _ = fmt.Fprintf(e.out, "%s: %s %s in %s%s: %s\n", e.tier, e.label(i), word, round(took), note, step.Command())
			_, _ = e.out.Write(buffer.Bytes())
			if b := buffer.Bytes(); len(b) > 0 && b[len(b)-1] != '\n' {
				_, _ = e.out.Write([]byte{'\n'})
			}
		}
		if e.status[i] == failed && step.Critical && e.critical < 0 {
			e.critical = i
			e.cancel()
		}
		e.mu.Unlock()
	}
}

// label is a step's place, such as [3/9 rust].
func (e *execution) label(i int) string {
	return fmt.Sprintf("[%d/%d %s]", i+1, len(e.steps), e.steps[i].Group)
}

// summary prints each failed, stopped, skipped and not-run step, and answers whether every
// step passed.
func (e *execution) summary(ctx context.Context, took time.Duration) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	var bad []string
	for i, s := range e.status {
		if s == passed {
			continue
		}
		what := map[status]string{failed: "failed", stopped: "stopped", skipped: "skipped, an earlier step of its chain did not pass", notRun: "not run"}[s]
		if s == failed && e.steps[i].Critical {
			what = "failed, critical"
		}
		line := fmt.Sprintf("%s: %s %s: %s: %s", e.tier, e.label(i), what, e.steps[i].Why, e.steps[i].Command())
		if e.errs[i] != "" {
			line += ": " + e.errs[i]
		}
		bad = append(bad, line)
	}
	if len(bad) == 0 {
		_, _ = fmt.Fprintf(e.out, "%s: passed: %d steps in %s\n", e.tier, len(e.steps), took.Round(time.Second))
		return true
	}
	switch {
	case ctx.Err() != nil:
		_, _ = fmt.Fprintf(e.out, "%s: interrupted after %s; the running steps and their children were ended\n", e.tier, took.Round(time.Second))
	case e.critical >= 0:
		_, _ = fmt.Fprintf(e.out, "%s: the critical step %s failed after %s; it stopped the rest\n", e.tier, e.label(e.critical), took.Round(time.Second))
	default:
		_, _ = fmt.Fprintf(e.out, "%s: failed after %s\n", e.tier, took.Round(time.Second))
	}
	for _, line := range bad {
		_, _ = fmt.Fprintln(e.out, line)
	}
	return false
}

// lockedWriter is a live step's output, written under the execution's lock. last is the last
// byte written, 0 before any.
type lockedWriter struct {
	e    *execution
	last byte
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.e.mu.Lock()
	defer w.e.mu.Unlock()
	if len(p) > 0 {
		w.last = p[len(p)-1]
	}
	return w.e.out.Write(p)
}

func round(d time.Duration) time.Duration { return d.Round(100 * time.Millisecond) }

// errOutputHeld is a step that exited 0 while a child it left behind still held its output
// open: the step passed.
var errOutputHeld = errors.New("a child process kept its output open")

// stepWaitDelay is how long a step's output may stay open after the step exits.
const stepWaitDelay = 10 * time.Second

// execStep runs a step's command at root. The step stays in forge-checks' process group, the
// group make runs it in, so a signal to that group, the merge queue's SIGTERM and then SIGKILL,
// reaches every step and its children, as it did when the steps ran one at a time. When ctx
// ends, a critical failure or an interrupt that reached forge-checks alone, the step and every
// process under it are stopped and killed by their process tree (killTree). On Linux the step
// also gets SIGKILL when forge-checks dies (Pdeathsig). waitDelay bounds the wait for a child
// that holds the output after the step exits.
func execStep(root string, waitDelay time.Duration) stepFunc {
	return func(ctx context.Context, step checktier.Step, out io.Writer) error {
		//nolint:forbidigo // debt(process): runs a check plan step in make's process group, ended by its process tree; runner.Runner gives it a group of its own
		cmd := exec.CommandContext(ctx, step.Args[0], step.Args[1:]...) // #nosec G204 G702 -- the plan's own commands.
		cmd.Dir = filepath.Join(root, step.Dir)
		cmd.Env = append(os.Environ(), step.Env...)
		cmd.Stdout, cmd.Stderr = out, out
		cmd.SysProcAttr = stepAttributes()
		cmd.Cancel = func() error { killTree(cmd.Process.Pid); return nil }
		cmd.WaitDelay = waitDelay
		// Pdeathsig is tied to the thread that starts the child, so that thread must not be
		// one the runtime retires while the step runs; an unlocked thread is never retired.
		runtime.LockOSThread()
		err := cmd.Start()
		runtime.UnlockOSThread()
		if err != nil {
			return err
		}
		err = cmd.Wait()
		if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
			return errOutputHeld
		}
		return err
	}
}

// killTree stops pid and every process under it, finding each new child until no new one
// appears, and then kills them all, so none can fork or be orphaned meanwhile.
func killTree(pid int) {
	stopped := map[int]bool{}
	for range 10 {
		grew := false
		for _, p := range descendants(pid) {
			if !stopped[p] {
				stopped[p] = true
				grew = true
				_ = syscall.Kill(p, syscall.SIGSTOP)
			}
		}
		if !grew {
			break
		}
	}
	for p := range stopped {
		_ = syscall.Kill(p, syscall.SIGKILL)
	}
}

// descendants is pid and every process under it, from a table of each process's parent.
func descendants(pid int) []int {
	children := map[int][]int{}
	for child, parent := range parents() {
		children[parent] = append(children[parent], child)
	}
	out := []int{pid}
	for i := 0; i < len(out); i++ {
		out = append(out, children[out[i]]...)
	}
	return out
}
