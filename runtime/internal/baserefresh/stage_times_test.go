package baserefresh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

type timedWork struct {
	failData bool
	traced   io.Writer
}

func (*timedWork) source(context.Context) error  { return nil }
func (*timedWork) storage(context.Context) error { return nil }
func (*timedWork) build(context.Context) error   { return nil }
func (w *timedWork) data(context.Context) error {
	if w.failData {
		return errors.New("fixture data refusal")
	}
	return nil
}
func (*timedWork) seal(context.Context) error             { return nil }
func (*timedWork) verify(context.Context) error           { return nil }
func (*timedWork) publish(context.Context) error          { return nil }
func (*timedWork) result(context.Context) (Result, error) { return Result{}, nil }
func (*timedWork) close()                                 {}
func (w *timedWork) traceRequests(output io.Writer)       { w.traced = output }

func TestRunPrintsEachStageDurationAndPassesVerboseOutputToTheWork(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	directory := t.TempDir()
	value := fixtureIntent(t, directory, strings.Repeat("6", 32))
	var output, verbose bytes.Buffer
	work := &timedWork{failData: true}
	service := Service{directory: filepath.Join(directory, "workflow"), output: &output,
		create: func(context.Context, machined.BaseVerificationGate) (intent, error) { return value, nil },
		work:   func(*workspace) applicationWork { return work },
	}.WithRequestTimes(&verbose)
	if _, err := service.Run(t.Context(), Options{}); err == nil || !strings.Contains(err.Error(), "fixture data refusal") {
		t.Fatal("the data refusal was lost", err)
	}
	if work.traced != &verbose {
		t.Fatal("verbose output did not reach the runtime work")
	}
	for _, line := range []string{"source done in ", "storage done in ", "build done in ", "data stopped in "} {
		if !regexp.MustCompile(`(?m)^Application base 6{32}: ` + line + `[0-9.]+(ns|µs|ms|s)$`).MatchString(output.String()) {
			t.Fatalf("output lacks %q with a duration:\n%s", line, output.String())
		}
	}
	if strings.Contains(output.String(), "seal") {
		t.Fatal("a stage after the refusal ran", output.String())
	}

	// A resumed operation times only the stages it still runs.
	output.Reset()
	work.failData = false
	if _, err := service.Run(t.Context(), Options{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "build") || !strings.Contains(output.String(), "data done in ") || !strings.Contains(output.String(), "publish done in ") {
		t.Fatal("resumed stages were not timed alone", output.String())
	}
}
