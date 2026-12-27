package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// fireExecStdinTimer replaces the wait for a first byte with a channel the test closes.
func fireExecStdinTimer(t *testing.T) (fire func()) {
	t.Helper()
	fired := make(chan time.Time)
	previous := execStdinTimer
	execStdinTimer = func() <-chan time.Time { return fired }
	t.Cleanup(func() { execStdinTimer = previous })
	return sync.OnceFunc(func() { close(fired) })
}

// readSteps is an input whose Reads run one step each and then end.
type readSteps struct{ steps []func() string }

func (r *readSteps) Read(p []byte) (int, error) {
	if len(r.steps) == 0 {
		return 0, io.EOF
	}
	step := r.steps[0]
	r.steps = r.steps[1:]
	return copy(p, step()), nil
}

func stdinPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = write.Close(); _ = read.Close() })
	return read, write
}

// stdinSocket is a socket as standard input and its other end.
func stdinSocket(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs := os.NewFile(uintptr(pair[0]), "stdin"), os.NewFile(uintptr(pair[1]), "peer")
	t.Cleanup(func() { _ = theirs.Close(); _ = ours.Close() })
	return ours, theirs
}

func runExecWithStdin(t *testing.T, f *execFakeDaemon, stdin io.Reader, args ...string) (string, string, error) {
	t.Helper()
	type result struct {
		out, errOut string
		err         error
	}
	done := make(chan result, 1)
	go func() {
		var out, errOut bytes.Buffer
		root := NewRootCommand(Dependencies{
			In: stdin, Out: &out, ErrOut: &errOut, DaemonSocket: f.socket, IntentDir: f.intents,
			ResolveConfig: func(config.Options) (config.Resolved, error) { return config.Resolved{}, nil },
		})
		root.SetArgs(args)
		err := root.Execute()
		done <- result{out.String(), errOut.String(), err}
	}()
	select {
	case got := <-done:
		return got.out, got.errOut, got.err
	case <-time.After(20 * time.Second):
		t.Fatal("sw exec hung on standard input")
		return "", "", nil
	}
}

func echoStdin(args map[string]any) (int, string, string, *contract.ErrorDetail) {
	in, _ := args["stdin"].(string)
	return 0, "got:" + in, "", nil
}

func TestExecStartsWhenAnInheritedSocketNeverSendsOrCloses(t *testing.T) {
	fireExecStdinTimer(t)()
	f := startExecFakeDaemon(t)
	f.execHandler = echoStdin
	idle, _ := stdinSocket(t)
	stdout, stderr, err := runExecWithStdin(t, f, idle, "exec", "9054", "--", "cat")
	if err != nil || stdout != "got:" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if !strings.Contains(stderr, "--stdin wait") {
		t.Fatalf("the note must name the way to wait for input, got %q", stderr)
	}
}

// stderrWatch closes said once the text has been written to it.
type stderrWatch struct {
	mu   sync.Mutex
	text bytes.Buffer
	want string
	said chan struct{}
}

func (w *stderrWatch) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	before := strings.Contains(w.text.String(), w.want)
	n, err := w.text.Write(p)
	if !before && strings.Contains(w.text.String(), w.want) {
		close(w.said)
	}
	return n, err
}

// A command must not start on a pipe whose writer is only slow: it would run with no input and
// could empty a file. sw says once that it waits, also under --quiet, since it looks stuck.
func TestExecWaitsForASlowPipeAndSaysSoOnce(t *testing.T) {
	fireExecStdinTimer(t)()
	f := startExecFakeDaemon(t)
	f.execHandler = echoStdin
	slow, write := stdinPipe(t)
	stderr := &stderrWatch{want: "still waiting for standard input", said: make(chan struct{})}
	var stdout bytes.Buffer
	root := NewRootCommand(Dependencies{
		In: slow, Out: &stdout, ErrOut: stderr, DaemonSocket: f.socket, IntentDir: f.intents,
		ResolveConfig: func(config.Options) (config.Resolved, error) { return config.Resolved{}, nil },
	})
	root.SetArgs([]string{"-q", "exec", "9054", "--", "cat"})
	done := make(chan error, 1)
	go func() { done <- root.Execute() }()
	select {
	case <-stderr.said:
	case err := <-done:
		t.Fatalf("the command ran before its input came: stdout=%q err=%v", stdout.String(), err)
	case <-time.After(20 * time.Second):
		t.Fatal("sw did not say what it waits for")
	}
	if _, err := write.WriteString("DATA"); err != nil {
		t.Fatal(err)
	}
	_ = write.Close()
	if err := <-done; err != nil || stdout.String() != "got:DATA" {
		t.Fatalf("stdout=%q err=%v", stdout.String(), err)
	}
	if said := stderr.text.String(); strings.Count(said, "waiting") != 1 || !strings.Contains(said, "--stdin none") {
		t.Fatalf("stderr=%q", said)
	}
}

func TestExecWaitForInputEndsWhenCancelled(t *testing.T) {
	idle, _ := stdinPipe(t)
	ctx, cancel := context.WithCancel(t.Context())
	fireExecStdinTimer(t)()
	_, _, err := readExecStdin(ctx, idle, execStdinAuto, cancel)
	if cliErrorCode(err) != "SW_OPERATION_CANCELLED" || clierror.ExitCode(err) != exitOperationCancelled {
		t.Fatalf("err=%v", err)
	}
}

func TestExecTakesAClosedStdinAsNone(t *testing.T) {
	closed, _ := stdinPipe(t)
	_ = closed.Close()
	data, unclaimed, err := readExecStdin(t.Context(), closed, execStdinAuto, func() {})
	if len(data) != 0 || unclaimed != nil || err != nil {
		t.Fatalf("data=%q unclaimed=%v err=%v", data, unclaimed, err)
	}
}

func TestExecStdinNoneIgnoresInputWithoutWaiting(t *testing.T) {
	f := startExecFakeDaemon(t)
	f.execHandler = echoStdin
	idle, write := stdinPipe(t)
	if _, err := write.WriteString("ignored"); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := runExecWithStdin(t, f, idle, "exec", "9054", "--stdin", "none", "--", "cat")
	if err != nil || stdout != "got:" || strings.Contains(stderr, "no input") {
		t.Fatalf("stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}
}

// Once a byte has arrived the input is real, so a pause in the middle does not cut it short.
func TestExecReadsPipedStdinToItsEndAfterTheFirstByte(t *testing.T) {
	fire := fireExecStdinTimer(t)
	f := startExecFakeDaemon(t)
	f.execHandler = echoStdin
	input := &readSteps{steps: []func() string{
		func() string { return "one," },
		func() string { fire(); return "two" },
	}}
	stdout, _, err := runExecWithStdin(t, f, input, "exec", "9054", "--", "cat")
	if err != nil || stdout != "got:one,two" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
}

func TestExecStdinWaitReadsInputHoweverSlow(t *testing.T) {
	// The wait for a first byte is over before the input sends anything.
	fireExecStdinTimer(t)()
	f := startExecFakeDaemon(t)
	f.execHandler = echoStdin
	stdout, _, err := runExecWithStdin(t, f, strings.NewReader("slow"), "exec", "9054", "--stdin", "wait", "--", "cat")
	if err != nil || stdout != "got:slow" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
}

// A socket's slow writer must never have its input dropped behind an exit status of 0.
func TestExecFailsWhenASocketSendsAfterTheCommandStartedWithoutIt(t *testing.T) {
	fireExecStdinTimer(t)()
	f := startExecFakeDaemon(t)
	input, peer := stdinSocket(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		if _, err := peer.WriteString("late"); err != nil {
			t.Error(err)
		}
		return echoStdin(args)
	}
	stdout, _, err := runExecWithStdin(t, f, input, "exec", "9054", "--", "cat")
	if cliErrorCode(err) != "SW_EXEC_STDIN_LATE" || clierror.ExitCode(err) == 0 {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}

	// Under -o json, late stdin emits ONE combined JSON document with error.reason == SW_EXEC_STDIN_LATE.
	fireExecStdinTimer(t)()
	input2, peer2 := stdinSocket(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		if _, err := peer2.WriteString("late2"); err != nil {
			t.Error(err)
		}
		return echoStdin(args)
	}
	stdoutJSON, _, err := runExecWithStdin(t, f, input2, "-o", "json", "exec", "9054", "--", "cat")
	if cliErrorCode(err) != "SW_EXEC_STDIN_LATE" {
		t.Fatalf("json stdout=%q err=%v", stdoutJSON, err)
	}
	resp := decodeSingleStructuredError(t, stdoutJSON)
	if *resp.Error.Reason != "SW_EXEC_STDIN_LATE" {
		t.Fatalf("reason=%q, want SW_EXEC_STDIN_LATE", *resp.Error.Reason)
	}
	if resp.NextCommand == "" {
		t.Fatalf("expected next_command on SW_EXEC_STDIN_LATE: %+v", resp)
	}
}

func TestExecStreamsLargePipedStdinWhole(t *testing.T) {
	f := startExecFakeDaemon(t)
	want := bytes.Repeat([]byte("0123456789abcdef"), 5<<20/16)
	var got []byte
	f.termFrames = func(_ string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		for _, in := range inputs() {
			if in.DataBase64 != nil {
				chunk, _ := base64.StdEncoding.DecodeString(*in.DataBase64)
				got = append(got, chunk...)
			}
		}
		status := 0
		return []contract.TerminalFrame{{Kind: contract.TerminalFrameKindExit, Status: &status}}
	}
	read, write := stdinPipe(t)
	go func() {
		_, _ = write.Write(want)
		_ = write.Close()
	}()
	if _, _, err := runExecWithStdin(t, f, read, "exec", "9054", "--", "cat"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("delivered %d bytes, want %d", len(got), len(want))
	}
}

func TestExecRefusesAnUnknownOrConflictingStdinMode(t *testing.T) {
	f := startExecFakeDaemon(t)
	for _, args := range [][]string{
		{"exec", "9054", "--stdin", "maybe", "--", "cat"},
		{"exec", "9054", "-t", "--stdin", "none", "--", "cat"},
		{"exec", "9054", "-t", "--stdin", "wait", "--", "cat"},
		{"exec", "9054", "--script", "x.sh", "--stdin", "wait"},
	} {
		if _, _, err := runExecWithStdin(t, f, strings.NewReader(""), args...); cliErrorCode(err) != "SW_EXEC_STDIN_INVALID" {
			t.Errorf("%v: err=%v", args, err)
		}
	}
}

func TestExecStdinNoneWithScriptSucceedsWithoutReadingHostStdin(t *testing.T) {
	f := startExecFakeDaemon(t)
	scriptBody := "#!/bin/sh\necho from-script\n"
	scriptPath := filepath.Join(t.TempDir(), "run.sh")
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o700); err != nil {
		t.Fatal(err)
	}
	var got []byte
	f.termFrames = func(_ string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		for _, in := range inputs() {
			if in.DataBase64 != nil {
				chunk, _ := base64.StdEncoding.DecodeString(*in.DataBase64)
				got = append(got, chunk...)
			}
		}
		status := 0
		return []contract.TerminalFrame{{Kind: contract.TerminalFrameKindExit, Status: &status}}
	}
	idle, write := stdinPipe(t)
	if _, err := write.WriteString("ignored-host-stdin"); err != nil {
		t.Fatal(err)
	}
	// Writer intentionally stays open to prove --stdin none --script never waits on host stdin.
	if _, _, err := runExecWithStdin(t, f, idle, "exec", "9054", "--stdin", "none", "--script", scriptPath); err != nil {
		t.Fatalf("exec --stdin none --script failed: %v", err)
	}
	if string(got) != scriptBody {
		t.Fatalf("streamed script = %q, want %q", string(got), scriptBody)
	}
}

func TestExecUnclaimedStdinGoroutineExitsAfterArrived(t *testing.T) {
	for _, sendLate := range []bool{true, false} {
		name := "no late input"
		if sendLate {
			name = "late input"
		}
		t.Run(name, func(t *testing.T) {
			fireExecStdinTimer(t)()
			ours, theirs := stdinSocket(t)
			data, unclaimed, err := readExecStdin(t.Context(), ours, execStdinAuto, func() {})
			if err != nil || len(data) != 0 || unclaimed == nil {
				t.Fatalf("data=%q unclaimed=%v err=%v", data, unclaimed, err)
			}
			if sendLate {
				if _, err := theirs.WriteString("late"); err != nil {
					t.Fatal(err)
				}
			}
			got := unclaimed.arrived()
			if got != sendLate {
				t.Fatalf("arrived()=%v, want %v", got, sendLate)
			}
			if !sendLate {
				// Unblock stdin.Read so the goroutine can observe stop and exit.
				_ = theirs.Close()
			}
			select {
			case <-unclaimed.done:
			case <-time.After(2 * time.Second):
				t.Fatal("unclaimed stdin reader goroutine leaked after arrived()")
			}
		})
	}
}
