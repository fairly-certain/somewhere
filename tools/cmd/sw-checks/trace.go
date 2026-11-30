package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/checktier"
)

// TraceEnv set to 1 makes forge-checks print the wall time of each phase of a tier to
// standard error: each command the plan reads, the plan itself, each preflight and each step,
// in milliseconds. It changes nothing that runs (docs/contributing/gates.md, "Where the time
// goes").
const TraceEnv = "SOMEWHERE_CHECKS_TRACE"

// tracer prints phase times. A nil tracer prints nothing.
type tracer struct {
	mu    sync.Mutex
	w     io.Writer
	start time.Time
}

func newTracer(on bool, w io.Writer) *tracer {
	if !on {
		return nil
	}
	return &tracer{w: w, start: time.Now()}
}

// since prints what took the time from began to now, and when that ended, from the start.
func (t *tracer) since(what string, began time.Time) {
	if t == nil {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = fmt.Fprintf(t.w, "trace: %6d ms, ended at %6d ms: %s\n", now.Sub(began).Milliseconds(), now.Sub(t.start).Milliseconds(), what)
}

// step wraps run so each step's time is traced.
func (t *tracer) step(run stepFunc) stepFunc {
	if t == nil {
		return run
	}
	return func(ctx context.Context, step checktier.Step, out io.Writer) error {
		began := time.Now()
		err := run(ctx, step, out)
		t.since("step "+string(step.Group)+": "+step.Command(), began)
		return err
	}
}

type tracerKey struct{}

func withTracer(ctx context.Context, t *tracer) context.Context {
	return context.WithValue(ctx, tracerKey{}, t)
}

func tracerOf(ctx context.Context) *tracer {
	t, _ := ctx.Value(tracerKey{}).(*tracer)
	return t
}

// traceCommand traces a command output runs.
func traceCommand(ctx context.Context, began time.Time, name string, args []string) {
	tracerOf(ctx).since("run "+name+" "+strings.Join(args, " "), began)
}
