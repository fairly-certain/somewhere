package cli

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"sync"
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

func TestExecStartsWhenInheritedStdinNeverSendsOrCloses(t *testing.T) {
	fireExecStdinTimer(t)()
	f := startExecFakeDaemon(t)
	f.execHandler = echoStdin
	idle, _ := stdinPipe(t)
	stdout, stderr, err := runExecWithStdin(t, f, idle, "exec", "9054", "--", "cat")
	if err != nil || stdout != "got:" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if !strings.Contains(stderr, "--stdin wait") {
		t.Fatalf("the note must name the way to wait for input, got %q", stderr)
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

// A slow writer must never have its input dropped behind an exit status of 0.
func TestExecFailsWhenInputArrivesAfterTheCommandStartedWithoutIt(t *testing.T) {
	fireExecStdinTimer(t)()
	f := startExecFakeDaemon(t)
	commandRuns, taken := make(chan struct{}), make(chan struct{})
	input := &readSteps{steps: []func() string{func() string {
		<-commandRuns
		defer close(taken)
		return "late"
	}}}
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		close(commandRuns)
		<-taken
		return echoStdin(args)
	}
	stdout, _, err := runExecWithStdin(t, f, input, "exec", "9054", "--", "cat")
	if cliErrorCode(err) != "SW_EXEC_STDIN_LATE" || clierror.ExitCode(err) == 0 {
		t.Fatalf("stdout=%q err=%v", stdout, err)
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
		{"exec", "9054", "--script", "x.sh", "--stdin", "wait"},
	} {
		if _, _, err := runExecWithStdin(t, f, strings.NewReader(""), args...); cliErrorCode(err) != "SW_EXEC_STDIN_INVALID" {
			t.Errorf("%v: err=%v", args, err)
		}
	}
}
