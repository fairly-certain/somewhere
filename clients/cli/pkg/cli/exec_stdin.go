package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"golang.org/x/term"
)

// The values of sw exec --stdin.
const (
	execStdinAuto = "auto"
	execStdinWait = "wait"
	execStdinNone = "none"
)

// execStdinFirstByteWait is how long --stdin auto gives an input to send its first byte or
// close. A program that starts sw often leaves its own idle socket as stdin, and that never
// ends, so after this the command starts without one. A pipe may have a slow writer whose
// input the command needs, so after this sw says what it waits for and waits on.
const execStdinFirstByteWait = 2 * time.Second

// execStdinLateGrace lets input that reached a socket as the command ended be seen.
const execStdinLateGrace = 50 * time.Millisecond

// execStdinTimer fires once execStdinFirstByteWait is over. Tests fire it themselves.
var execStdinTimer = func() <-chan time.Time { return time.After(execStdinFirstByteWait) }

func validateExecStdinMode(mode string, interactive bool, scriptPath string) error {
	switch mode {
	case execStdinAuto:
		return nil
	case execStdinNone:
		if interactive {
			return clierror.New("SW_EXEC_STDIN_INVALID", "--stdin none cannot be combined with -t/--tty, which uses interactive standard input")
		}
		// --stdin none with --script is a valid no-op: both ignore host standard input
		// while --script streams the local script file.
		return nil
	case execStdinWait:
		if interactive {
			return clierror.New("SW_EXEC_STDIN_INVALID", "--stdin wait cannot be combined with -t/--tty, which uses interactive standard input")
		}
		if scriptPath != "" {
			return clierror.New("SW_EXEC_STDIN_INVALID", "--stdin wait cannot be combined with --script, which streams the script file on standard input")
		}
		return nil
	default:
		return clierror.New("SW_EXEC_STDIN_INVALID", fmt.Sprintf("--stdin %q must be auto, wait or none", mode))
	}
}

type stdinRead struct {
	data []byte
	err  error
}

// unclaimedStdin watches an input the command started without. Input that turns up after all
// was never delivered, so the caller must not report success.
type unclaimedStdin struct {
	first chan stdinRead
	stop  func()
	done  chan struct{}
}

// arrived reports whether any input turned up since the command started.
func (u *unclaimedStdin) arrived() bool {
	if u == nil {
		return false
	}
	if u.stop != nil {
		defer u.stop()
	}
	select {
	case got := <-u.first:
		return len(got.data) > 0
	case <-time.After(execStdinLateGrace):
		return false
	}
}

func errLateExecStdin() error {
	return clierror.New("SW_EXEC_STDIN_LATE", fmt.Sprintf("input arrived more than %s after sw exec began, so the command ran without it", execStdinFirstByteWait)).
		WithHint("Run it again with --stdin wait, which reads input to its end before starting the command.")
}

// readExecStdin reads a piped command's standard input whole. It has to end first, because
// remote providers take the input with the command. A command must never start with input
// silently missing, so in auto mode only an input that is certain to hold none is skipped: a
// terminal, a closed descriptor, or a socket that sends no byte and does not close within
// execStdinFirstByteWait, which comes back as unclaimed. Anything else is waited for, and
// waiting is told once when that time is over. Once a byte arrives the rest is read to its end.
type execStdinOptions struct {
	nonInteractive bool
	nextCommand    string
}

func readExecStdin(ctx context.Context, stdin io.Reader, mode string, waiting func()) ([]byte, *unclaimedStdin, error) {
	return readExecStdinWithOptions(ctx, stdin, mode, execStdinOptions{}, waiting)
}

func readExecStdinWithOptions(ctx context.Context, stdin io.Reader, mode string, opts execStdinOptions, waiting func()) ([]byte, *unclaimedStdin, error) {
	if stdin == nil || mode == execStdinNone {
		return nil, nil, nil
	}
	socket := false
	if file, ok := stdin.(*os.File); ok {
		if term.IsTerminal(int(file.Fd())) {
			return nil, nil, nil
		}
		info, err := file.Stat()
		if errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) {
			return nil, nil, nil
		}
		socket = err == nil && info.Mode()&os.ModeSocket != 0
	}
	// The reads run apart from this function, so that Ctrl-C ends a wait on an idle input.
	first, whole := make(chan stdinRead, 1), make(chan stdinRead, 1)
	more, stop, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	stopOnce := sync.OnceFunc(func() { close(stop) })
	go func() {
		defer close(done)
		buf := make([]byte, 32<<10)
		var n int
		var err error
		for n == 0 && err == nil {
			n, err = stdin.Read(buf)
		}
		first <- stdinRead{data: buf[:n], err: err}
		select {
		case <-more:
		case <-stop:
			return
		case <-ctx.Done():
			return
		}
		data := buf[:n]
		if err == nil {
			data, err = io.ReadAll(io.MultiReader(bytes.NewReader(data), stdin))
		}
		if errors.Is(err, io.EOF) {
			err = nil
		}
		whole <- stdinRead{data: data, err: err}
	}()
	cancelled := func() error {
		return clierror.New("SW_OPERATION_CANCELLED", "stopped waiting for standard input; the command was not started").WithExitCode(exitOperationCancelled)
	}
	var grace <-chan time.Time
	if mode == execStdinAuto {
		grace = execStdinTimer()
	}
	for arrived := false; !arrived; {
		select {
		case <-first:
			arrived = true
		case <-ctx.Done():
			stopOnce()
			return nil, nil, cancelled()
		case <-grace:
			if socket {
				return nil, &unclaimedStdin{first: first, stop: stopOnce, done: done}, nil
			}
			if opts.nonInteractive {
				stopOnce()
				refusal := clierror.New("SW_EXEC_STDIN_AMBIGUOUS", "standard input is an open idle pipe under --non-interactive; specify whether the command expects stdin").
					WithHint("Pass --stdin none if the command takes no input, or --stdin wait to wait for piped input.")
				if opts.nextCommand != "" {
					refusal = refusal.WithNextCommand(opts.nextCommand)
				}
				return nil, nil, refusal
			}
			grace = nil
			waiting()
		}
	}
	close(more)
	select {
	case got := <-whole:
		return got.data, nil, got.err
	case <-ctx.Done():
		return nil, nil, cancelled()
	}
}
