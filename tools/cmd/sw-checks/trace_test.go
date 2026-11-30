package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/checktier"
)

// The trace names each step and command with its time when it is on, and prints nothing,
// nor changes a step's result, when it is off.
func TestTheTracePrintsEachPhaseOnlyWhenOn(t *testing.T) {
	t.Parallel()
	step := checktier.Step{Group: checktier.Go, Dir: "cli", Args: []string{"go", "vet", "./..."}}
	pass := func(context.Context, checktier.Step, io.Writer) error { return nil }
	for _, on := range []bool{false, true} {
		var w bytes.Buffer
		trace := newTracer(on, &w)
		ctx := withTracer(t.Context(), trace)
		if err := trace.step(pass)(ctx, step, io.Discard); err != nil {
			t.Fatal(err)
		}
		if _, err := output(ctx, t.TempDir(), "git", "--version"); err != nil {
			t.Fatal(err)
		}
		got := w.String()
		if !on {
			if got != "" {
				t.Fatalf("the trace is off and printed %q", got)
			}
			continue
		}
		for _, want := range []string{"ms: step go: (cd cli && go vet ./...)\n", "ms: run git --version\n"} {
			if !strings.Contains(got, want) {
				t.Fatalf("the trace lacks %q:\n%s", want, got)
			}
		}
	}
}
