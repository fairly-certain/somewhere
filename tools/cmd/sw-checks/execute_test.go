package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/checktier"
)

// fakeSteps runs each step by its first argument's behaviour.
type fakeSteps struct {
	mu   sync.Mutex
	ran  []string
	does map[string]func(ctx context.Context, out io.Writer) error
}

func (f *fakeSteps) run(ctx context.Context, step checktier.Step, out io.Writer) error {
	f.mu.Lock()
	f.ran = append(f.ran, step.Args[0])
	f.mu.Unlock()
	if do := f.does[step.Args[0]]; do != nil {
		return do(ctx, out)
	}
	return nil
}

func (f *fakeSteps) hasRun(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.ran {
		if r == name {
			return true
		}
	}
	return false
}

func step(group checktier.Group, name string, critical bool) checktier.Step {
	return checktier.Step{Group: group, Why: "the " + name + " step", Args: []string{name}, Critical: critical}
}

var errFailed = errors.New("exit status 1")

// A critical failure in one group ends the other group's running step and leaves every later
// step not run; the summary names each.
func TestACriticalFailureStopsTheOtherGroup(t *testing.T) {
	goStarted := make(chan struct{})
	f := &fakeSteps{does: map[string]func(context.Context, io.Writer) error{
		"cargo-check": func(context.Context, io.Writer) error {
			<-goStarted
			return errFailed
		},
		"go-test": func(ctx context.Context, _ io.Writer) error {
			close(goStarted)
			<-ctx.Done()
			return ctx.Err()
		},
	}}
	steps := []checktier.Step{
		step(checktier.First, "typos", false),
		step(checktier.Rust, "cargo-check", true), step(checktier.Rust, "cargo-test", false),
		step(checktier.Go, "go-test", false), step(checktier.Go, "go-lint", false),
		step(checktier.Last, "swd-rust", false),
	}
	var out bytes.Buffer
	if execute(t.Context(), checktier.Smoke, steps, &out, f.run) {
		t.Fatal("a critical failure passed")
	}
	for _, name := range []string{"cargo-test", "go-lint", "swd-rust"} {
		if f.hasRun(name) {
			t.Errorf("%s ran after the critical failure", name)
		}
	}
	text := out.String()
	for _, want := range []string{
		"smoke: [2/6 rust] failed in", "smoke: [4/6 go] stopped in",
		"smoke: the critical step [2/6 rust] failed after",
		"smoke: [2/6 rust] failed, critical: the cargo-check step: cargo-check",
		"smoke: [3/6 rust] not run: the cargo-test step: cargo-test",
		"smoke: [4/6 go] stopped: the go-test step: go-test",
		"smoke: [5/6 go] not run", "smoke: [6/6 last] not run",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the output has no %q:\n%s", want, text)
		}
	}
}

// A collected failure is recorded and the run goes on; the exit is a failure.
func TestACollectedFailureContinues(t *testing.T) {
	f := &fakeSteps{does: map[string]func(context.Context, io.Writer) error{
		"clippy": func(_ context.Context, out io.Writer) error {
			_, _ = fmt.Fprintln(out, "warning: needless borrow")
			return errFailed
		},
	}}
	steps := []checktier.Step{
		step(checktier.Rust, "clippy", false), step(checktier.Rust, "cargo-test", false),
		step(checktier.Go, "go-test", false), step(checktier.Last, "swd-rust", false),
	}
	var out bytes.Buffer
	if execute(t.Context(), checktier.Smoke, steps, &out, f.run) {
		t.Fatal("a failed step passed")
	}
	for _, name := range []string{"cargo-test", "go-test", "swd-rust"} {
		if !f.hasRun(name) {
			t.Errorf("%s did not run after a collected failure", name)
		}
	}
	text := out.String()
	for _, want := range []string{"smoke: [1/4 rust] failed in", "warning: needless borrow", "smoke: failed after", "smoke: [1/4 rust] failed: the clippy step: clippy"} {
		if !strings.Contains(text, want) {
			t.Errorf("the output has no %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "not run") {
		t.Errorf("a collected failure left a step not run:\n%s", text)
	}
}

// A failed step of a chain skips its chain's later steps and no other step.
func TestAChainSkipsItsLaterSteps(t *testing.T) {
	f := &fakeSteps{does: map[string]func(context.Context, io.Writer) error{
		"eval": func(context.Context, io.Writer) error { return errFailed },
	}}
	chained := func(name string) checktier.Step {
		s := step(checktier.Last, name, false)
		s.Chain = "scorecard"
		return s
	}
	steps := []checktier.Step{chained("rm"), chained("eval"), step(checktier.Last, "doc-links", false), chained("descriptors"), chained("check")}
	var out bytes.Buffer
	if execute(t.Context(), checktier.Targeted, steps, &out, f.run) {
		t.Fatal("a failed chain passed")
	}
	for name, want := range map[string]bool{"rm": true, "eval": true, "doc-links": true, "descriptors": false, "check": false} {
		if f.hasRun(name) != want {
			t.Errorf("%s ran: %v, want %v", name, !want, want)
		}
	}
	if !strings.Contains(out.String(), "targeted: [5/5 last] skipped, an earlier step of its chain did not pass") {
		t.Errorf("the summary does not name the skipped step:\n%s", out.String())
	}
}

// The output of steps that run at once is printed whole, a step at a time; a step streams
// when it runs alone.
func TestConcurrentOutputDoesNotInterleave(t *testing.T) {
	// Each step waits for the other to start, so both run at once.
	var arrived sync.WaitGroup
	arrived.Add(2)
	write := func(tag string) func(context.Context, io.Writer) error {
		return func(_ context.Context, out io.Writer) error {
			arrived.Done()
			arrived.Wait()
			for i := range 200 {
				_, _ = fmt.Fprintf(out, "%s %d\n", tag, i)
			}
			return nil
		}
	}
	f := &fakeSteps{does: map[string]func(context.Context, io.Writer) error{"rust": write("R"), "go": write("G")}}
	var out bytes.Buffer
	if !execute(t.Context(), checktier.Smoke, []checktier.Step{step(checktier.Rust, "rust", false), step(checktier.Go, "go", false)}, &out, f.run) {
		t.Fatalf("the steps failed:\n%s", out.String())
	}
	var tags []string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "R ") || strings.HasPrefix(line, "G ") {
			if len(tags) == 0 || tags[len(tags)-1] != line[:1] {
				tags = append(tags, line[:1])
			}
		}
	}
	if len(tags) != 2 {
		t.Errorf("the two steps' output interleaves: runs of %v", tags)
	}
	// Alone, a step streams: its header comes before its output, not after.
	var alone bytes.Buffer
	execute(t.Context(), checktier.Smoke, []checktier.Step{step(checktier.First, "typos", false)}, &alone, (&fakeSteps{does: map[string]func(context.Context, io.Writer) error{
		"typos": func(_ context.Context, out io.Writer) error { _, _ = fmt.Fprintln(out, "output"); return nil },
	}}).run)
	if !strings.Contains(alone.String(), "smoke: [1/1 first] typos\noutput\nsmoke: [1/1 first] passed in") {
		t.Errorf("a step alone does not stream:\n%s", alone.String())
	}
}

// An interrupt ends the running steps' process groups, a background child included, and
// leaves the rest not run.
func TestAnInterruptEndsTheChildren(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	steps := []checktier.Step{
		{Group: checktier.Rust, Why: "a step that leaves a child", Args: []string{"sh", "-c", "sleep 60 & echo $! >" + pidFile + "; wait"}},
		{Group: checktier.Last, Why: "after", Args: []string{"true"}},
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan bool)
	var out bytes.Buffer
	go func() { done <- execute(ctx, checktier.Smoke, steps, &out, execStep(dir, stepWaitDelay)) }()
	pid := waitFor(t, func() (int, bool) {
		text, err := os.ReadFile(pidFile) // #nosec G304 -- the test's own file.
		if err != nil {
			return 0, false
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(text)))
		return n, err == nil
	})
	cancel()
	if <-done {
		t.Fatal("an interrupted run passed")
	}
	waitFor(t, func() (int, bool) { return 0, syscall.Kill(pid, 0) != nil })
	if !strings.Contains(out.String(), "smoke: interrupted after") || !strings.Contains(out.String(), "[2/2 last] not run") {
		t.Errorf("the summary:\n%s", out.String())
	}
}

// waitFor polls ready until it answers true, for up to ten seconds.
func waitFor(t *testing.T, ready func() (int, bool)) int {
	t.Helper()
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if v, ok := ready(); ok {
			return v
		}
		select {
		case <-deadline:
			t.Fatal("timed out")
		case <-tick.C:
		}
	}
}

// A step's output without a final newline does not join the next line, buffered or live.
func TestOutputWithoutANewlineEndsItsBlock(t *testing.T) {
	partial := func(_ context.Context, out io.Writer) error { _, _ = fmt.Fprint(out, "no newline"); return nil }
	f := &fakeSteps{does: map[string]func(context.Context, io.Writer) error{"a": partial, "b": partial}}
	var out bytes.Buffer
	execute(t.Context(), checktier.Smoke, []checktier.Step{step(checktier.Rust, "a", false), step(checktier.Go, "b", false), step(checktier.Last, "a", false)}, &out, f.run)
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "no newline") && line != "no newline" {
			t.Errorf("a line joins the step's output: %q\n%s", line, out.String())
		}
	}
	if n := strings.Count(out.String(), "no newline\n"); n != 3 {
		t.Errorf("%d of 3 blocks end with a newline:\n%s", n, out.String())
	}
}

// --outputs appends code= and mac= in GitHub's format to what the file holds.
func TestWriteOutputs(t *testing.T) {
	file := filepath.Join(t.TempDir(), "github_output")
	if err := os.WriteFile(file, []byte("earlier=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := writeOutputs(file, checktier.CIScope{Code: true, Why: []string{"code=true: a.go", "mac=false: nothing"}}, &out); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(file) // #nosec G304 -- the test's own file.
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != "earlier=1\ncode=true\nmac=false\n" {
		t.Errorf("the output file: %q", text)
	}
	if !strings.Contains(out.String(), "ci: code=true: a.go") {
		t.Errorf("the reasons: %q", out.String())
	}
	if err := run(t.Context(), []string{"smoke", "--outputs", file}, nil, &out); err == nil || !strings.Contains(err.Error(), "--outputs needs --plan") {
		t.Errorf("--outputs without --plan: %v", err)
	}
}

func concurrentStep(group checktier.Group, name string, critical bool, chain string) checktier.Step {
	return checktier.Step{Group: group, Why: "the " + name + " step", Args: []string{name}, Critical: critical, Chain: chain, Concurrent: true}
}

// Concurrent steps in a batch run in parallel with non-interleaved output, while steps
// sharing a non-empty Chain stay strictly sequential and skip later chain steps on failure.
func TestConcurrentBatchRunsInParallelAndRespectsChains(t *testing.T) {
	t.Parallel()
	// Two unchained steps wait on a barrier to prove true concurrent execution.
	var arrived sync.WaitGroup
	arrived.Add(2)
	var chainOrder []string
	var orderMu sync.Mutex
	record := func(name string) {
		orderMu.Lock()
		chainOrder = append(chainOrder, name)
		orderMu.Unlock()
	}
	f := &fakeSteps{does: map[string]func(context.Context, io.Writer) error{
		"go-vet": func(_ context.Context, out io.Writer) error {
			arrived.Done()
			arrived.Wait()
			for i := range 50 {
				_, _ = fmt.Fprintf(out, "V %d\n", i)
			}
			return nil
		},
		"go-test": func(_ context.Context, out io.Writer) error {
			arrived.Done()
			arrived.Wait()
			for i := range 50 {
				_, _ = fmt.Fprintf(out, "T %d\n", i)
			}
			return nil
		},
		"lint-1": func(context.Context, io.Writer) error {
			record("lint-1")
			return errFailed
		},
		"lint-2": func(context.Context, io.Writer) error {
			record("lint-2")
			return nil
		},
	}}
	steps := []checktier.Step{
		concurrentStep(checktier.Go, "go-vet", false, ""),
		concurrentStep(checktier.Go, "go-test", false, ""),
		concurrentStep(checktier.Go, "lint-1", false, "lint"),
		concurrentStep(checktier.Go, "lint-2", false, "lint"),
	}
	var out bytes.Buffer
	if execute(t.Context(), checktier.Smoke, steps, &out, f.run) {
		t.Fatal("failed lint-1 should fail execution")
	}
	if f.hasRun("lint-2") {
		t.Error("lint-2 ran after earlier chain step lint-1 failed")
	}
	if len(chainOrder) != 1 || chainOrder[0] != "lint-1" {
		t.Errorf("chainOrder = %v, want [lint-1]", chainOrder)
	}
	// Verify V and T output blocks did not interleave.
	var tags []string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "V ") || strings.HasPrefix(line, "T ") {
			if len(tags) == 0 || tags[len(tags)-1] != line[:1] {
				tags = append(tags, line[:1])
			}
		}
	}
	if len(tags) != 2 {
		t.Errorf("concurrent step output interleaved: runs of %v", tags)
	}
}

// In Go, critical concurrent steps (go build) form a barriered batch before non-critical
// steps (go vet / go test / lint): a critical build failure stops its sibling build and
// prevents any non-critical step from starting.
func TestConcurrentCriticalBatchBarriersNonCriticalBatch(t *testing.T) {
	t.Parallel()
	siblingStarted := make(chan struct{})
	f := &fakeSteps{does: map[string]func(context.Context, io.Writer) error{
		"build-cli": func(context.Context, io.Writer) error {
			<-siblingStarted
			return errFailed
		},
		"build-runtime": func(ctx context.Context, _ io.Writer) error {
			close(siblingStarted)
			<-ctx.Done()
			return ctx.Err()
		},
	}}
	steps := []checktier.Step{
		concurrentStep(checktier.Go, "build-cli", true, ""),
		concurrentStep(checktier.Go, "build-runtime", true, ""),
		concurrentStep(checktier.Go, "go-vet", false, ""),
		concurrentStep(checktier.Go, "go-test", false, ""),
	}
	var out bytes.Buffer
	if execute(t.Context(), checktier.Smoke, steps, &out, f.run) {
		t.Fatal("critical build failure passed")
	}
	for _, name := range []string{"go-vet", "go-test"} {
		if f.hasRun(name) {
			t.Errorf("%s ran despite critical build batch failing", name)
		}
	}
	text := out.String()
	for _, want := range []string{"failed, critical", "[2/4 go] stopped", "[3/4 go] not run", "[4/4 go] not run"} {
		if !strings.Contains(text, want) {
			t.Errorf("output missing %q:\n%s", want, text)
		}
	}
}
