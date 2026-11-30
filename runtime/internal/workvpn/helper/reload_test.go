package helper

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// fastReload is newReload with waits short enough for a test.
func fastReload(fake *runner.Fake, labels ...string) *reload {
	r := newReload(fake, DaemonPlist, labels...)
	r.drainWait, r.poll = time.Second, time.Millisecond
	r.backoff = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	return r
}

var (
	launchctlOK = runner.FakeResult{}
	labelGone   = runner.FakeResult{Result: runner.Result{ExitCode: 113}, Err: errors.New("exit status 113")}
)

func refused(code int) runner.FakeResult {
	return runner.FakeResult{Result: runner.Result{ExitCode: code, Stderr: []byte(fmt.Sprintf("Bootstrap failed: %d\n", code))}, Err: fmt.Errorf("exit status %d", code)}
}

// launchctlCalls renders each call as its launchctl arguments.
func launchctlCalls(fake *runner.Fake) []string {
	calls, _ := fake.Snapshot()
	rendered := make([]string, 0, len(calls))
	for _, call := range calls {
		rendered = append(rendered, strings.Join(call.Args, " "))
	}
	return rendered
}

func TestReloadRetriesABootstrapRefusedWithError5(t *testing.T) {
	fake := &runner.Fake{Responses: []runner.FakeResult{launchctlOK, labelGone, refused(5), launchctlOK}}
	if err := fastReload(fake, DaemonLabel).apply(context.Background()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	want := []string{
		"bootout system/" + DaemonLabel,
		"print system/" + DaemonLabel,
		"bootstrap system " + DaemonPlist,
		"bootstrap system " + DaemonPlist,
	}
	if got := launchctlCalls(fake); !slices.Equal(got, want) {
		t.Fatalf("calls:\n got %q\nwant %q", got, want)
	}
}

// The bootstrap waits until launchctl print finds neither label; a label that has gone is
// not asked about again.
func TestReloadWaitsForLingeringLabelsBeforeTheBootstrap(t *testing.T) {
	fake := &runner.Fake{Responses: []runner.FakeResult{launchctlOK, launchctlOK, launchctlOK, labelGone, launchctlOK, labelGone, launchctlOK}}
	if err := fastReload(fake, DaemonLabel, legacyLabel).apply(context.Background()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	want := []string{
		"bootout system/" + DaemonLabel,
		"bootout system/" + legacyLabel,
		"print system/" + DaemonLabel,
		"print system/" + legacyLabel,
		"print system/" + DaemonLabel,
		"print system/" + DaemonLabel,
		"bootstrap system " + DaemonPlist,
	}
	if got := launchctlCalls(fake); !slices.Equal(got, want) {
		t.Fatalf("calls:\n got %q\nwant %q", got, want)
	}
}

func TestReloadGivesUpWithTheCommandThatLoadsTheHelper(t *testing.T) {
	manual := "sudo launchctl bootstrap system " + DaemonPlist
	t.Run("error 5 every time", func(t *testing.T) {
		fake := &runner.Fake{Responses: []runner.FakeResult{launchctlOK, labelGone, refused(5), refused(5), refused(5), refused(5), launchctlOK}}
		err := fastReload(fake, DaemonLabel).apply(context.Background())
		if err == nil || !strings.Contains(err.Error(), "in 4 tries") || !strings.Contains(err.Error(), "Bootstrap failed: 5") || !strings.HasSuffix(err.Error(), manual) {
			t.Fatalf("apply: %v", err)
		}
		if got := launchctlCalls(fake); len(got) != 6 {
			t.Fatalf("calls: %q", got)
		}
	})
	t.Run("a refusal that is not transient", func(t *testing.T) {
		fake := &runner.Fake{Responses: []runner.FakeResult{launchctlOK, labelGone, refused(22), launchctlOK}}
		err := fastReload(fake, DaemonLabel).apply(context.Background())
		if err == nil || strings.Contains(err.Error(), "tries") || !strings.HasSuffix(err.Error(), manual) {
			t.Fatalf("apply: %v", err)
		}
		if got := launchctlCalls(fake); len(got) != 3 {
			t.Fatalf("calls: %q", got)
		}
	})
	t.Run("a label launchd does not let go", func(t *testing.T) {
		// The fake answers every print, so launchd never lets the label go; the reload
		// still asks once the wait ends, and says the label lingered.
		fake := &runner.Fake{}
		r := fastReload(fake, DaemonLabel)
		r.drainWait = 5 * time.Millisecond
		r.run = &refuseBootstrap{Fake: fake, code: 22}
		err := r.apply(context.Background())
		if err == nil || !strings.Contains(err.Error(), "still held "+DaemonLabel) || !strings.HasSuffix(err.Error(), manual) {
			t.Fatalf("apply: %v", err)
		}
	})
	t.Run("a cancelled install", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		fake := &runner.Fake{}
		err := fastReload(fake, DaemonLabel).apply(ctx)
		if err == nil || !strings.Contains(err.Error(), context.Canceled.Error()) || !strings.HasSuffix(err.Error(), manual) {
			t.Fatalf("apply: %v", err)
		}
	})
}

// refuseBootstrap answers prints as held through Fake and refuses every bootstrap with code.
type refuseBootstrap struct {
	*runner.Fake
	code int
}

func (r *refuseBootstrap) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	result, err := r.Fake.Run(ctx, command)
	if len(command.Args) > 0 && command.Args[0] == "bootstrap" {
		response := refused(r.code)
		return response.Result, response.Err
	}
	return result, err
}
