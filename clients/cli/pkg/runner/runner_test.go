package runner

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

func TestExecRunnerCapturesOutputAndExitCode(t *testing.T) {
	result, err := (ExecRunner{}).Run(context.Background(), Command{
		Name: "sh",
		Args: []string{"-c", "printf out; printf err >&2; exit 7"},
	})
	if err == nil {
		t.Fatal("Run unexpectedly succeeded")
	}
	if string(result.Stdout) != "out" || string(result.Stderr) != "err" || result.ExitCode != 7 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestDisplayRedactsArgumentsAndEnvironmentValues(t *testing.T) {
	display := Display(Command{
		Name:          "example",
		Args:          []string{"--token", "super-secret", "visible"},
		SensitiveArgs: map[int]bool{1: true},
		Env:           map[string]string{"API_TOKEN": "another-secret"},
	})
	if strings.Contains(display, "super-secret") || strings.Contains(display, "another-secret") {
		t.Fatalf("Display leaked a secret: %s", display)
	}
	for _, want := range []string{"<redacted>", "visible", "API_TOKEN"} {
		if !strings.Contains(display, want) {
			t.Fatalf("Display %q missing %q", display, want)
		}
	}
}

func TestFakeRecordsCalls(t *testing.T) {
	fake := &Fake{}
	if _, err := fake.Run(context.Background(), Command{Name: "git", Args: []string{"status"}}); err != nil {
		t.Fatal(err)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 1 || calls[0].Name != "git" {
		t.Fatalf("unexpected calls: %#v", calls)
	}
}

func TestCommandLineQuotesOnlyWhatNeedsIt(t *testing.T) {
	line, err := CommandLine(Command{Name: "orb", Args: []string{"run", "-m", "int-9054", "-w", "/home/dev/it's here"}})
	if err != nil {
		t.Fatal(err)
	}
	if line != `orb run -m int-9054 -w '/home/dev/it'\''s here'` {
		t.Fatalf("CommandLine() = %s", line)
	}
}

func TestCommandLineRefusesSensitiveArguments(t *testing.T) {
	if _, err := CommandLine(Command{Name: "forge", Args: []string{"secret"}, SensitiveArgs: map[int]bool{0: true}}); err == nil {
		t.Fatal("expected sensitive arguments to be refused")
	}
	if _, err := CommandLine(Command{}); err == nil {
		t.Fatal("expected an empty executable name to be refused")
	}
}

// TestDiscardOutputReturnsWhenABackgroundChildKeepsRunning pins the clipboard
// hang fix: xclip forks a child that keeps the command's stdout and stderr
// open, so a captured pipe would block Run until that child exits.
func TestDiscardOutputReturnsWhenABackgroundChildKeepsRunning(t *testing.T) {
	start := time.Now()
	result, err := (ExecRunner{}).Run(context.Background(), Command{
		Name: "sh", Args: []string{"-c", "sleep 5 & exit 3"}, DiscardOutput: true,
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Run waited %s for the background child", elapsed)
	}
	if err == nil || result.ExitCode != 3 || len(result.Stdout) != 0 {
		t.Fatalf("exit status must still be reported: result=%+v err=%v", result, err)
	}
}

// TestCancelStopsDescendantsAndReturnsPromptly pins that cancelling a captured
// command kills its whole process group: a shell's background child must not
// keep the capture pipes open past the cancellation, nor run on afterwards.
func TestCancelStopsDescendantsAndReturnsPromptly(t *testing.T) {
	if hasControllingTerminal() {
		t.Skip("children share the terminal's foreground group")
	}
	pidFile := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := (ExecRunner{}).Run(ctx, Command{
			Name: "sh", Args: []string{"-c", `sleep 30 & echo $! >"$PID_FILE"; wait`},
			Env: map[string]string{"PID_FILE": pidFile},
		})
		finished <- err
	}()
	var data []byte
	wait.Until(t, 10*time.Second, func() bool {
		data, _ = os.ReadFile(pidFile)
		return bytes.HasSuffix(data, []byte("\n"))
	}, "the command did not write its descendant's PID")
	descendant, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || descendant <= 1 {
		t.Fatalf("descendant PID %q: %v", data, err)
	}
	cancelled := time.Now()
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("a cancelled command succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its cancellation")
	}
	if elapsed := time.Since(cancelled); elapsed > time.Second {
		t.Fatalf("Run returned %s after its cancellation", elapsed)
	}
	// Run sends the group its SIGKILL before it returns, so the descendant has
	// ended or has the kill pending now.
	if ended, seen := killedNow(t, descendant); !ended {
		t.Fatalf("descendant %d kept running after cancellation: %s", descendant, seen)
	}
}

// TestCancelWithTerminalReturnsWhenDescendantsHoldPipes: with a controlling
// terminal the child stays in the foreground group and only it is killed, so
// a descendant that inherited the capture pipes could otherwise keep Run
// waiting for as long as it lives.
func TestCancelWithTerminalReturnsWhenDescendantsHoldPipes(t *testing.T) {
	previous := hasControllingTerminal
	hasControllingTerminal = func() bool { return true }
	t.Cleanup(func() { hasControllingTerminal = previous })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := (ExecRunner{}).Run(ctx, Command{Name: "sh", Args: []string{"-c", `sleep 30 & sleep 30`}})
	if err == nil {
		t.Fatal("a cancelled command succeeded")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Run returned %s after a 100ms deadline", elapsed)
	}
}

// Started hears the child's process ID before the command finishes.
func TestStartedHearsTheChildProcessID(t *testing.T) {
	var pid int
	if _, err := (ExecRunner{}).Run(context.Background(), Command{Name: "true", Started: func(p int) { pid = p }}); err != nil || pid <= 0 {
		t.Fatalf("pid %d: %v", pid, err)
	}
}
